//! Gunther Universal Scalability Law (USL) partition conductance analyzer and
//! Bayesian Ochiai Spectrum-Based Fault Localizer (`SPECIFICATION.md` Section 2.4).

use std::collections::{BTreeMap, BTreeSet};

use interlinked_core::json::JsonValue;
use interlinked_cortex::{USL_CHINESE_WALL_BETA, USL_SINGLE_AGENT_BETA};

/// Hardware-aligned worker cap when cross-shard coherency contention `beta_hat == 0.0`.
pub const DEFAULT_ZERO_BETA_MAX_WORKERS: usize = 32;
const MAX_FINITE_USL_WORKERS: usize = 1024;

/// Gunther USL multi-agent partition routing verdict derived from cross-shard co-change
/// conductance `beta_hat` and serial contention `sigma_hat`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UslPartitionVerdict {
    /// Low coherency drag (`beta_hat <= 0.15`): parallel fan-out up to `max_workers`.
    ParallelFanOut { max_workers: usize, beta_hat: f64 },
    /// Moderate coherency drag (`0.15 < beta_hat <= 0.22`): downshift to a 2-agent
    /// blind Builder/Verifier Chinese-Wall pair.
    ChineseWallPair { beta_hat: f64 },
    /// Severe coherency thrashing (`beta_hat > 0.22`): enforce single-agent execution.
    SingleAgentDownshift { beta_hat: f64 },
}

impl UslPartitionVerdict {
    /// Returns the measured cross-shard partition conductance `beta_hat` in `[0.0, 1.0]`.
    #[must_use]
    pub const fn beta_hat(self) -> f64 {
        match self {
            Self::ParallelFanOut { beta_hat, .. }
            | Self::ChineseWallPair { beta_hat }
            | Self::SingleAgentDownshift { beta_hat } => beta_hat,
        }
    }

    /// Returns the recommended active worker ceiling for this verdict.
    #[must_use]
    pub const fn recommended_workers(self) -> usize {
        match self {
            Self::ParallelFanOut { max_workers, .. } => max_workers,
            Self::ChineseWallPair { .. } => 2,
            Self::SingleAgentDownshift { .. } => 1,
        }
    }

    /// Canonical machine-readable verdict tag.
    #[must_use]
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::ParallelFanOut { .. } => "parallel_fan_out",
            Self::ChineseWallPair { .. } => "chinese_wall_pair",
            Self::SingleAgentDownshift { .. } => "single_agent_downshift",
        }
    }

    /// Serializes this USL verdict into deterministic JSON.
    #[must_use]
    pub fn to_json(self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "verdict".to_string(),
            JsonValue::Str(self.kind_str().to_string()),
        );
        map.insert("betaHat".to_string(), JsonValue::Float(self.beta_hat()));
        map.insert(
            "recommendedWorkers".to_string(),
            JsonValue::Int(i64::try_from(self.recommended_workers()).unwrap_or(i64::MAX)),
        );
        if let Self::ParallelFanOut { max_workers, .. } = self {
            map.insert(
                "maxWorkers".to_string(),
                JsonValue::Int(i64::try_from(max_workers).unwrap_or(i64::MAX)),
            );
        }
        JsonValue::Object(map)
    }
}

/// Evaluates Gunther's Universal Scalability Law (USL) coherency conductance across a proposed
/// multi-agent file-shard partition.
///
/// Computes `beta_hat = cross_shard_weight / total_induced_weight` over `cochange_edges`
/// whose endpoints reside in `shard_files`:
/// - `beta_hat > 0.22` -> [`UslPartitionVerdict::SingleAgentDownshift`]
/// - `0.15 < beta_hat <= 0.22` -> [`UslPartitionVerdict::ChineseWallPair`]
/// - `beta_hat <= 0.15` -> [`UslPartitionVerdict::ParallelFanOut`] with
///   `max_workers = floor(sqrt((1.0 - sigma_hat) / beta_hat))`.
#[must_use]
pub fn evaluate_usl_conductance(
    shard_files: &[Vec<String>],
    cochange_edges: &[(String, String, f64)],
    sigma_hat: f64,
) -> UslPartitionVerdict {
    let (membership, has_overlap) = build_shard_membership(shard_files);
    let beta_hat = compute_partition_beta_hat(&membership, has_overlap, cochange_edges);

    if !beta_hat.is_finite() || beta_hat > USL_SINGLE_AGENT_BETA {
        UslPartitionVerdict::SingleAgentDownshift { beta_hat }
    } else if beta_hat > USL_CHINESE_WALL_BETA {
        UslPartitionVerdict::ChineseWallPair { beta_hat }
    } else {
        let max_workers = compute_usl_max_workers(beta_hat, sigma_hat);
        UslPartitionVerdict::ParallelFanOut {
            max_workers,
            beta_hat,
        }
    }
}

fn normalize_shard_path(raw: &str) -> String {
    let slash_norm = raw.trim().replace('\\', "/");
    slash_norm
        .strip_prefix("./")
        .unwrap_or(&slash_norm)
        .to_string()
}

fn build_shard_membership(
    shard_files: &[Vec<String>],
) -> (BTreeMap<String, BTreeSet<usize>>, bool) {
    let mut membership: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut has_overlap = false;

    for (shard_idx, files) in shard_files.iter().enumerate() {
        for raw_file in files {
            let norm = normalize_shard_path(raw_file);
            if norm.is_empty() {
                continue;
            }
            let owners = membership.entry(norm).or_default();
            owners.insert(shard_idx);
            if owners.len() > 1 {
                has_overlap = true;
            }
        }
    }

    (membership, has_overlap)
}

fn compute_partition_beta_hat(
    membership: &BTreeMap<String, BTreeSet<usize>>,
    has_overlap: bool,
    cochange_edges: &[(String, String, f64)],
) -> f64 {
    let mut total_weight = 0.0_f64;
    let mut cross_weight = 0.0_f64;

    for (src, dst, weight) in cochange_edges {
        if !weight.is_finite() || *weight <= 0.0 {
            continue;
        }
        let norm_src = normalize_shard_path(src);
        let norm_dst = normalize_shard_path(dst);
        let (Some(src_shards), Some(dst_shards)) =
            (membership.get(&norm_src), membership.get(&norm_dst))
        else {
            continue;
        };

        total_weight += *weight;
        if src_shards != dst_shards || src_shards.len() > 1 || dst_shards.len() > 1 {
            cross_weight += *weight;
        }
    }

    if total_weight <= 0.0 {
        return if has_overlap { 1.0 } else { 0.0 };
    }
    (cross_weight / total_weight).clamp(0.0, 1.0)
}

fn compute_usl_max_workers(beta_hat: f64, sigma_hat: f64) -> usize {
    if !sigma_hat.is_finite() || sigma_hat >= 1.0 {
        return 1;
    }
    let sigma = sigma_hat.max(0.0);
    if beta_hat <= f64::EPSILON {
        if sigma <= f64::EPSILON {
            return DEFAULT_ZERO_BETA_MAX_WORKERS;
        }
        return ((1.0 / sigma).floor() as usize).clamp(1, DEFAULT_ZERO_BETA_MAX_WORKERS);
    }

    let ratio = (1.0 - sigma) / beta_hat;
    (ratio.sqrt().floor() as usize).clamp(1, MAX_FINITE_USL_WORKERS)
}

/// Execution coverage trace of a single test run for Spectrum-Based Fault Localization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRunSpectrum {
    pub test_name: String,
    pub passed: bool,
    pub touched_symbols: Vec<String>,
}

/// Ranked suspicious symbol or file emitted by [`localize_fault_ochiai`].
#[derive(Debug, Clone, PartialEq)]
pub struct SuspiciousSymbol {
    pub symbol: String,
    pub ochiai_score: f64,
    pub bayesian_posterior: f64,
    pub failed_count: usize,
    pub passed_count: usize,
}

impl SuspiciousSymbol {
    /// Serializes this fault localization candidate into deterministic JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("symbol".to_string(), JsonValue::Str(self.symbol.clone()));
        map.insert(
            "ochiaiScore".to_string(),
            JsonValue::Float(self.ochiai_score),
        );
        map.insert(
            "posterior".to_string(),
            JsonValue::Float(self.bayesian_posterior),
        );
        map.insert(
            "failedCount".to_string(),
            JsonValue::Int(i64::try_from(self.failed_count).unwrap_or(i64::MAX)),
        );
        map.insert(
            "passedCount".to_string(),
            JsonValue::Int(i64::try_from(self.passed_count).unwrap_or(i64::MAX)),
        );
        JsonValue::Object(map)
    }
}

/// Ranks suspicious symbols or files from test coverage `spectrum` using the Ochiai similarity
/// coefficient under uniform priors:
/// `ochiai(s) = failed(s) / sqrt(total_failed * (failed(s) + passed(s)))`.
#[must_use]
pub fn localize_fault_ochiai(spectrum: &[TestRunSpectrum], top_k: usize) -> Vec<SuspiciousSymbol> {
    localize_fault_ochiai_with_priors(spectrum, &BTreeMap::new(), top_k)
}

/// Ranks suspicious symbols or files combining exact Ochiai similarity scores with optional
/// per-symbol Bayesian prior weights (e.g. hotspot churn or SZZ fault priors).
#[must_use]
pub fn localize_fault_ochiai_with_priors(
    spectrum: &[TestRunSpectrum],
    priors: &BTreeMap<String, f64>,
    top_k: usize,
) -> Vec<SuspiciousSymbol> {
    if spectrum.is_empty() || top_k == 0 {
        return Vec::new();
    }

    let (counts, total_failed) = accumulate_symbol_spectrum(spectrum);
    if counts.is_empty() {
        return Vec::new();
    }

    let mut weighted: Vec<(SuspiciousSymbol, f64)> = Vec::with_capacity(counts.len());
    let mut mass_sum = 0.0_f64;

    for (symbol, (failed_count, passed_count)) in counts {
        let ochiai_score = compute_ochiai_score(failed_count, passed_count, total_failed);
        let prior = resolve_prior_weight(priors, &symbol);
        let unnorm = prior * ochiai_score;
        mass_sum += unnorm;
        weighted.push((
            SuspiciousSymbol {
                symbol,
                ochiai_score,
                bayesian_posterior: 0.0,
                failed_count,
                passed_count,
            },
            unnorm,
        ));
    }

    let mut suspects: Vec<SuspiciousSymbol> = weighted
        .into_iter()
        .map(|(mut item, unnorm)| {
            if mass_sum > 0.0 {
                item.bayesian_posterior = unnorm / mass_sum;
            }
            item
        })
        .collect();

    sort_suspects(&mut suspects, !priors.is_empty());
    if suspects.len() > top_k {
        suspects.truncate(top_k);
    }
    suspects
}

fn accumulate_symbol_spectrum(
    spectrum: &[TestRunSpectrum],
) -> (BTreeMap<String, (usize, usize)>, usize) {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut total_failed = 0usize;

    for run in spectrum {
        if !run.passed {
            total_failed = total_failed.saturating_add(1);
        }
        let mut unique_in_run: BTreeSet<&str> = BTreeSet::new();
        for raw_sym in &run.touched_symbols {
            let trimmed = raw_sym.trim();
            if !trimmed.is_empty() {
                unique_in_run.insert(trimmed);
            }
        }
        for sym in unique_in_run {
            let entry = counts.entry(sym.to_string()).or_insert((0, 0));
            if run.passed {
                entry.1 = entry.1.saturating_add(1);
            } else {
                entry.0 = entry.0.saturating_add(1);
            }
        }
    }

    (counts, total_failed)
}

fn compute_ochiai_score(failed_s: usize, passed_s: usize, total_failed: usize) -> f64 {
    if total_failed == 0 || failed_s == 0 {
        return 0.0;
    }
    let denom = ((total_failed as f64) * ((failed_s + passed_s) as f64)).sqrt();
    if denom <= 0.0 {
        0.0
    } else {
        (failed_s as f64) / denom
    }
}

fn resolve_prior_weight(priors: &BTreeMap<String, f64>, symbol: &str) -> f64 {
    if priors.is_empty() {
        return 1.0;
    }
    priors
        .get(symbol)
        .copied()
        .filter(|p| p.is_finite() && *p >= 0.0)
        .unwrap_or(0.5)
}

fn sort_suspects(suspects: &mut [SuspiciousSymbol], sort_by_posterior_first: bool) {
    suspects.sort_by(|a, b| {
        let primary = if sort_by_posterior_first {
            b.bayesian_posterior
                .total_cmp(&a.bayesian_posterior)
                .then_with(|| b.ochiai_score.total_cmp(&a.ochiai_score))
        } else {
            b.ochiai_score
                .total_cmp(&a.ochiai_score)
                .then_with(|| b.bayesian_posterior.total_cmp(&a.bayesian_posterior))
        };
        primary
            .then_with(|| b.failed_count.cmp(&a.failed_count))
            .then_with(|| a.passed_count.cmp(&b.passed_count))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn usl_conductance_classifies_fan_out_chinese_wall_and_single_agent_boundaries() {
        let shards = vec![
            vec!["src/a.rs".to_string(), "src/b.rs".to_string()],
            vec!["src/c.rs".to_string(), "src/d.rs".to_string()],
        ];

        // 1. Low cross-shard coupling: cross = 0.5, intra = 9.5 -> beta_hat = 0.05 <= 0.15
        // floor(sqrt((1.0 - 0.05) / 0.05)) = floor(sqrt(19.0)) = 4
        let low_edges = vec![
            ("src/a.rs".to_string(), "src/b.rs".to_string(), 5.0),
            ("src/c.rs".to_string(), "src/d.rs".to_string(), 4.5),
            ("src/b.rs".to_string(), "src/c.rs".to_string(), 0.5),
            // Unassigned external edge ignored cleanly
            (
                "src/other1.rs".to_string(),
                "src/other2.rs".to_string(),
                99.0,
            ),
        ];
        let v_fan = evaluate_usl_conductance(&shards, &low_edges, 0.05);
        match v_fan {
            UslPartitionVerdict::ParallelFanOut {
                max_workers,
                beta_hat,
            } => {
                assert_eq!(max_workers, 4);
                assert!((beta_hat - 0.05).abs() < 1e-12);
            }
            other => panic!("expected ParallelFanOut, got {other:?}"),
        }
        assert_eq!(v_fan.recommended_workers(), 4);
        assert_eq!(
            v_fan.to_json().get("verdict").and_then(JsonValue::as_str),
            Some("parallel_fan_out")
        );

        // 2. Exact 0.15 boundary stays in ParallelFanOut: floor(sqrt((1.0 - 0.10) / 0.15)) = floor(sqrt(6)) = 2
        let boundary_15 = vec![
            ("src/a.rs".to_string(), "src/b.rs".to_string(), 8.5),
            ("src/b.rs".to_string(), "src/c.rs".to_string(), 1.5),
        ];
        let v_15 = evaluate_usl_conductance(&shards, &boundary_15, 0.10);
        assert_eq!(
            v_15,
            UslPartitionVerdict::ParallelFanOut {
                max_workers: 2,
                beta_hat: 0.15
            }
        );

        // 3. Moderate coupling: 0.15 < beta_hat = 0.20 <= 0.22 -> ChineseWallPair
        let mid_edges = vec![
            ("src/a.rs".to_string(), "src/b.rs".to_string(), 4.0),
            ("src/c.rs".to_string(), "src/d.rs".to_string(), 4.0),
            ("src/a.rs".to_string(), "src/d.rs".to_string(), 2.0),
        ];
        let v_cw = evaluate_usl_conductance(&shards, &mid_edges, 0.05);
        match v_cw {
            UslPartitionVerdict::ChineseWallPair { beta_hat } => {
                assert!((beta_hat - 0.20).abs() < 1e-12);
            }
            other => panic!("expected ChineseWallPair, got {other:?}"),
        }
        assert_eq!(v_cw.recommended_workers(), 2);

        // 4. High coupling: beta_hat = 0.40 > 0.22 -> SingleAgentDownshift
        let high_edges = vec![
            ("src\\a.rs".to_string(), "./src/b.rs".to_string(), 3.0),
            ("src/c.rs".to_string(), "src/d.rs".to_string(), 3.0),
            ("src/b.rs".to_string(), "src/c.rs".to_string(), 4.0),
        ];
        let v_single = evaluate_usl_conductance(&shards, &high_edges, 0.05);
        match v_single {
            UslPartitionVerdict::SingleAgentDownshift { beta_hat } => {
                assert!((beta_hat - 0.40).abs() < 1e-12);
            }
            other => panic!("expected SingleAgentDownshift, got {other:?}"),
        }
        assert_eq!(v_single.recommended_workers(), 1);
    }

    #[test]
    fn usl_conductance_handles_zero_beta_and_overlapping_shards() {
        let disjoint = vec![
            vec!["crates/a/lib.rs".to_string()],
            vec!["crates/b/lib.rs".to_string()],
        ];
        let zero_beta = evaluate_usl_conductance(&disjoint, &[], 0.05);
        assert_eq!(
            zero_beta,
            UslPartitionVerdict::ParallelFanOut {
                max_workers: 20,
                beta_hat: 0.0,
            }
        );

        // Duplicate file lease across two shards forces beta_hat = 1.0 -> SingleAgentDownshift
        let overlapping = vec![
            vec!["src/shared.rs".to_string()],
            vec!["src/shared.rs".to_string()],
        ];
        let v_overlap = evaluate_usl_conductance(&overlapping, &[], 0.05);
        assert_eq!(
            v_overlap,
            UslPartitionVerdict::SingleAgentDownshift { beta_hat: 1.0 }
        );
    }

    #[test]
    fn localize_fault_ochiai_computes_exact_scores_posteriors_and_prior_updates() {
        assert!(localize_fault_ochiai(&[], 5).is_empty());

        let spectrum = vec![
            TestRunSpectrum {
                test_name: "test_expired_jwt".to_string(),
                passed: false,
                touched_symbols: vec![
                    "auth::verify_jwt".to_string(),
                    "auth::parse_claims".to_string(),
                    // Duplicate touch in same test run must be deduplicated
                    "auth::parse_claims".to_string(),
                ],
            },
            TestRunSpectrum {
                test_name: "test_skewed_clock".to_string(),
                passed: false,
                touched_symbols: vec![
                    "auth::verify_jwt".to_string(),
                    "auth::parse_claims".to_string(),
                    "clock::now_utc".to_string(),
                ],
            },
            TestRunSpectrum {
                test_name: "test_valid_jwt".to_string(),
                passed: true,
                touched_symbols: vec!["auth::verify_jwt".to_string(), "clock::now_utc".to_string()],
            },
            TestRunSpectrum {
                test_name: "test_healthz".to_string(),
                passed: true,
                touched_symbols: vec!["http::healthz".to_string()],
            },
        ];

        // total_failed = 2
        // auth::parse_claims: failed=2, passed=0 -> 2 / sqrt(2 * 2) = 1.0
        // auth::verify_jwt:   failed=2, passed=1 -> 2 / sqrt(2 * 3) = 2 / sqrt(6)
        // clock::now_utc:     failed=1, passed=1 -> 1 / sqrt(2 * 2) = 0.5
        // http::healthz:      failed=0, passed=1 -> 0.0
        let ranked = localize_fault_ochiai(&spectrum, 10);
        assert_eq!(ranked.len(), 4);
        assert_eq!(ranked[0].symbol, "auth::parse_claims");
        assert!((ranked[0].ochiai_score - 1.0).abs() < 1e-12);
        assert_eq!(ranked[0].failed_count, 2);
        assert_eq!(ranked[0].passed_count, 0);

        assert_eq!(ranked[1].symbol, "auth::verify_jwt");
        let expected_verify = 2.0 / 6.0_f64.sqrt();
        assert!((ranked[1].ochiai_score - expected_verify).abs() < 1e-12);

        assert_eq!(ranked[2].symbol, "clock::now_utc");
        assert!((ranked[2].ochiai_score - 0.5).abs() < 1e-12);

        assert_eq!(ranked[3].symbol, "http::healthz");
        assert_eq!(ranked[3].ochiai_score, 0.0);
        assert_eq!(ranked[3].bayesian_posterior, 0.0);

        let posterior_sum: f64 = ranked.iter().map(|s| s.bayesian_posterior).sum();
        assert!((posterior_sum - 1.0).abs() < 1e-12);

        // Strong hotspot prior on auth::verify_jwt promotes it in Bayesian posterior ranking
        let mut priors = BTreeMap::new();
        priors.insert("auth::parse_claims".to_string(), 0.2);
        priors.insert("auth::verify_jwt".to_string(), 0.9);
        let prior_ranked = localize_fault_ochiai_with_priors(&spectrum, &priors, 2);
        assert_eq!(prior_ranked.len(), 2);
        assert_eq!(prior_ranked[0].symbol, "auth::verify_jwt");
        assert!(prior_ranked[0].to_json().get("ochiaiScore").is_some());
    }
}
