//! Directed Co-Change `ConnascenceGraph` (`SPECIFICATION.md` Section 2.3 Table 2).
//!
//! Tracks empirical `(src_hash: u64, dst_hash: u64)` co-change and rapid forgotten-twin
//! follow-up adjacency damped by hyperbolic Newman mega-commit weight `1 / (n_files - 1)`,
//! hard-capped at `n_files <= 30` to filter tree-wide formatting and squashed sweeps.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_crypto::siphash24;

/// Hard ceiling on changed files in a commit eligible for co-change connascence updates.
pub const MAX_NEWMAN_COMMIT_FILES: usize = 30;

const PATH_SIP_K0: u64 = 0x494C_4358_434F_4E4E;
const PATH_SIP_K1: u64 = 0x4452_4F4E_474F_3232;

/// Computes a deterministic 64-bit `SipHash-2-4` digest over a normalized POSIX relative path.
#[must_use]
pub fn path_hash64(rel_path: &str) -> u64 {
    let norm = normalize_posix_path(rel_path);
    siphash24(PATH_SIP_K0, PATH_SIP_K1, norm.as_bytes())
}

fn normalize_posix_path(rel_path: &str) -> String {
    rel_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

/// Computes hyperbolic Newman commit weight `1 / (n_files - 1)` quantized in `Q0.16` (`0..=65535`).
/// Returns `0` for single-file commits (`n_files <= 1`) and mega-commits (`n_files > 30`).
#[must_use]
pub const fn newman_commit_weight_q16(n_files: usize) -> u16 {
    if n_files <= 1 || n_files > MAX_NEWMAN_COMMIT_FILES {
        return 0;
    }
    let denom = (n_files - 1) as u32;
    (65_535_u32 / denom) as u16
}

/// Sorted 24-byte-convertible edge entry stored in `cortex.bin` `ConnascenceEdgeTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConnascenceEdge {
    pub src_hash: u64,
    pub dst_hash: u64,
    pub weight_q16: u16,
    pub survival_half_life: u16,
}

/// Directed empirical co-change graph over repository paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnascenceGraph {
    edges: BTreeMap<(u64, u64), u32>,
    touch_counts: BTreeMap<u64, u32>,
    known_paths: BTreeMap<u64, String>,
}

impl ConnascenceGraph {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
            touch_counts: BTreeMap::new(),
            known_paths: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Records co-changing files from a single commit using Newman `1 / (n_files - 1)` damping.
    /// Commits touching `> 30` files are ignored by the mega-commit cap.
    pub fn record_cochange_commit(&mut self, files: &[String]) {
        let unique = deduplicate_paths(files);
        for (h, norm) in &unique {
            self.known_paths.entry(*h).or_insert_with(|| norm.clone());
            let entry = self.touch_counts.entry(*h).or_insert(0);
            *entry = entry.saturating_add(1);
        }

        let weight = u32::from(newman_commit_weight_q16(unique.len()));
        if weight == 0 {
            return;
        }

        for (idx, &(ha, _)) in unique.iter().enumerate() {
            for &(hb, _) in unique.get(idx + 1..).unwrap_or(&[]) {
                self.add_directed_weight(ha, hb, weight);
                self.add_directed_weight(hb, ha, weight);
            }
        }
    }

    /// Records a rapid same-author follow-up commit patching forgotten companion files:
    /// boosts directed `(initial_src -> followup_dst)` weight without reverse symmetry.
    pub fn record_forgotten_twin_followup(
        &mut self,
        initial_files: &[String],
        followup_files: &[String],
    ) {
        let init_set = deduplicate_paths(initial_files);
        let follow_set = deduplicate_paths(followup_files);
        let total = init_set.len().saturating_add(follow_set.len());
        if init_set.is_empty() || follow_set.is_empty() || total > MAX_NEWMAN_COMMIT_FILES {
            return;
        }

        let init_hashes: BTreeSet<u64> = init_set.iter().map(|(h, _)| *h).collect();
        let boost = u32::from(newman_commit_weight_q16(total.max(2)));

        for (h_dst, norm_dst) in &follow_set {
            if init_hashes.contains(h_dst) {
                continue;
            }
            self.known_paths
                .entry(*h_dst)
                .or_insert_with(|| norm_dst.clone());
            for (h_src, norm_src) in &init_set {
                self.known_paths
                    .entry(*h_src)
                    .or_insert_with(|| norm_src.clone());
                self.add_directed_weight(*h_src, *h_dst, boost);
            }
        }
    }

    /// Returns saturated `Q0.16` weight for directed edge `(src_hash -> dst_hash)`.
    #[must_use]
    pub fn directed_weight_q16(&self, src_hash: u64, dst_hash: u64) -> u16 {
        self.edges
            .get(&(src_hash, dst_hash))
            .copied()
            .unwrap_or(0)
            .min(u32::from(u16::MAX)) as u16
    }

    /// Predicts top co-change twin targets `(dst_hash, optional_path, weight_q16)` for `edited_path`.
    #[must_use]
    pub fn predict_twins(
        &self,
        edited_path: &str,
        min_weight_q16: u16,
        limit: usize,
    ) -> Vec<(u64, Option<&str>, u16)> {
        let src = path_hash64(edited_path);
        let mut hits: Vec<(u64, Option<&str>, u16, u32)> = self
            .edges
            .range((src, 0)..=(src, u64::MAX))
            .filter_map(|(&(_, dst), &raw_w)| {
                let w = raw_w.min(u32::from(u16::MAX)) as u16;
                (w >= min_weight_q16).then(|| {
                    let name = self.known_paths.get(&dst).map(String::as_str);
                    (dst, name, w, raw_w)
                })
            })
            .collect();

        hits.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
        hits.truncate(limit);
        hits.into_iter().map(|(d, n, w, _)| (d, n, w)).collect()
    }

    /// Exports sorted [`ConnascenceEdge`] records for `cortex.bin`.
    #[must_use]
    pub fn to_table_entries(&self) -> Vec<ConnascenceEdge> {
        let mut out = Vec::with_capacity(self.edges.len());
        for (&(src_hash, dst_hash), &raw_w) in &self.edges {
            let weight_q16 = raw_w.min(u32::from(u16::MAX)) as u16;
            let touches = self
                .touch_counts
                .get(&dst_hash)
                .copied()
                .unwrap_or(1)
                .max(1);
            // Durable files touched rarely have higher survival half-life score
            let survival_half_life = (1024_u32 / touches).clamp(1, u32::from(u16::MAX)) as u16;
            out.push(ConnascenceEdge {
                src_hash,
                dst_hash,
                weight_q16,
                survival_half_life,
            });
        }
        out
    }

    /// Reconstructs a [`ConnascenceGraph`] from serialized table entries.
    #[must_use]
    pub fn from_table_entries(entries: &[ConnascenceEdge]) -> Self {
        let mut graph = Self::new();
        graph.merge_edges(entries);
        graph
    }

    /// Commutatively merges peer [`ConnascenceEdge`] deltas.
    pub fn merge_edges(&mut self, entries: &[ConnascenceEdge]) {
        for edge in entries {
            self.add_directed_weight(edge.src_hash, edge.dst_hash, u32::from(edge.weight_q16));
        }
    }

    fn add_directed_weight(&mut self, src: u64, dst: u64, delta_q16: u32) {
        if src == dst || delta_q16 == 0 {
            return;
        }
        let slot = self.edges.entry((src, dst)).or_insert(0);
        *slot = slot.saturating_add(delta_q16);
    }
}

fn deduplicate_paths(files: &[String]) -> Vec<(u64, String)> {
    let mut map = BTreeMap::new();
    for raw in files {
        let norm = normalize_posix_path(raw);
        if !norm.is_empty() {
            map.insert(path_hash64(&norm), norm);
        }
    }
    map.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newman_hyperbolic_damping_and_thirty_file_cap_hold() {
        assert_eq!(newman_commit_weight_q16(0), 0);
        assert_eq!(newman_commit_weight_q16(1), 0);
        assert_eq!(newman_commit_weight_q16(2), 65_535);
        assert_eq!(newman_commit_weight_q16(3), 32_767);
        assert!(newman_commit_weight_q16(30) > 0);
        assert_eq!(newman_commit_weight_q16(31), 0);

        let mut g = ConnascenceGraph::new();
        let mega: Vec<String> = (0..35).map(|i| format!("src/file_{i}.rs")).collect();
        g.record_cochange_commit(&mega);
        assert_eq!(
            g.edge_count(),
            0,
            "mega-commit > 30 files must emit zero edges"
        );
    }

    #[test]
    fn directed_forgotten_twin_boosts_forward_edge_and_predicts_companion() {
        let mut g = ConnascenceGraph::new();
        let pair = vec!["src/schema.rs".to_string(), "web/dto.ts".to_string()];
        g.record_cochange_commit(&pair);
        g.record_cochange_commit(&pair);

        g.record_forgotten_twin_followup(
            &["src/schema.rs".to_string()],
            &["db/seed.sql".to_string()],
        );

        let h_schema = path_hash64("src/schema.rs");
        let h_seed = path_hash64("db/seed.sql");
        assert!(g.directed_weight_q16(h_schema, h_seed) > 0);
        assert_eq!(g.directed_weight_q16(h_seed, h_schema), 0);

        let twins = g.predict_twins("src/schema.rs", 1000, 5);
        assert_eq!(twins.len(), 2);
        assert_eq!(twins[0].1, Some("web/dto.ts"));
        assert_eq!(twins[1].1, Some("db/seed.sql"));

        let roundtrip = ConnascenceGraph::from_table_entries(&g.to_table_entries());
        assert_eq!(
            roundtrip.directed_weight_q16(h_schema, h_seed),
            g.directed_weight_q16(h_schema, h_seed)
        );
    }
}
