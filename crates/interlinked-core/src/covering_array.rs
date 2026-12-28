//! Deterministic zero-dependency IPOG (In-Parameter-Order-General) $t$-way
//! combinatorial covering-array generator (`cs.DM`).
//!
//! Generates compact test matrices for interaction strength $t \in \{1, 2, 3\}$
//! guaranteeing 100% coverage of all $\binom{k}{t}$ parameter $t$-tuples with
//! SplitMix64 deterministic tie-breaking.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::CoreError;
use crate::json::JsonValue;

/// Default pairwise interaction strength ($t = 2$).
pub const DEFAULT_STRENGTH: usize = 2;

/// Default SplitMix64 deterministic tie-breaking seed.
pub const DEFAULT_SEED: u64 = 0x517C_C1B7_2722_0A95;

/// Maximum supported interaction strength ($t \in 1..=3$).
pub const MAX_STRENGTH: usize = 3;

/// Maximum number of parameters in a covering-array specification.
pub const MAX_PARAMETERS: usize = 16;

/// Maximum number of distinct values per parameter domain.
pub const MAX_VALUES_PER_PARAM: usize = 12;

/// Result of IPOG $t$-way covering-array generation.
#[derive(Debug, Clone, PartialEq)]
pub struct CoveringArray {
    pub strength: usize,
    pub parameters: Vec<String>,
    pub total_tuples: usize,
    pub covered_tuples: usize,
    pub full_cartesian_rows: u64,
    pub compression_ratio: f64,
    pub rows: Vec<BTreeMap<String, JsonValue>>,
}

impl CoveringArray {
    /// Serializes the covering array and coverage metrics as a JSON object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "ok".to_string(),
            JsonValue::Bool(self.covered_tuples == self.total_tuples),
        );
        root.insert(
            "strength".to_string(),
            JsonValue::Int(i64::try_from(self.strength).unwrap_or(i64::MAX)),
        );
        root.insert(
            "parameters".to_string(),
            JsonValue::Array(
                self.parameters
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "totalTuples".to_string(),
            JsonValue::Int(i64::try_from(self.total_tuples).unwrap_or(i64::MAX)),
        );
        root.insert(
            "coveredTuples".to_string(),
            JsonValue::Int(i64::try_from(self.covered_tuples).unwrap_or(i64::MAX)),
        );
        root.insert(
            "fullCartesianRows".to_string(),
            JsonValue::Int(i64::try_from(self.full_cartesian_rows).unwrap_or(i64::MAX)),
        );
        root.insert(
            "compressionRatio".to_string(),
            JsonValue::Float(self.compression_ratio),
        );
        root.insert(
            "count".to_string(),
            JsonValue::Int(i64::try_from(self.rows.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "rows".to_string(),
            JsonValue::Array(self.rows.iter().cloned().map(JsonValue::Object).collect()),
        );
        JsonValue::Object(root)
    }

    /// Renders an aligned Markdown table of generated test cases followed by a 1-line summary.
    #[must_use]
    pub fn to_markdown_table(&self) -> String {
        let mut headers = Vec::with_capacity(self.parameters.len() + 1);
        headers.push("#".to_string());
        for p in &self.parameters {
            headers.push(escape_md_cell(p));
        }

        let mut rendered_rows: Vec<Vec<String>> = Vec::with_capacity(self.rows.len());
        for (idx, row) in self.rows.iter().enumerate() {
            let mut cells = Vec::with_capacity(self.parameters.len() + 1);
            cells.push((idx + 1).to_string());
            for param in &self.parameters {
                let cell = match row.get(param) {
                    Some(JsonValue::Str(s)) => escape_md_cell(s),
                    Some(other) => escape_md_cell(&other.to_compact_string()),
                    None => String::new(),
                };
                cells.push(cell);
            }
            rendered_rows.push(cells);
        }

        let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count().max(1)).collect();
        for row in &rendered_rows {
            for (col, cell) in row.iter().enumerate() {
                if let Some(w) = widths.get_mut(col) {
                    *w = (*w).max(cell.chars().count());
                }
            }
        }

        let mut out = String::new();
        write_md_row(&mut out, &headers, &widths);
        let seps: Vec<String> = widths.iter().map(|&w| "-".repeat(w)).collect();
        write_md_row(&mut out, &seps, &widths);
        for row in &rendered_rows {
            write_md_row(&mut out, row, &widths);
        }
        let _ = write!(
            out,
            "\nGenerated {} rows covering {}/{} {}-way tuples (vs {} Cartesian rows)",
            self.rows.len(),
            self.covered_tuples,
            self.total_tuples,
            self.strength,
            self.full_cartesian_rows
        );
        out
    }
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn write_md_row(out: &mut String, cells: &[String], widths: &[usize]) {
    out.push('|');
    for (idx, cell) in cells.iter().enumerate() {
        let width = widths.get(idx).copied().unwrap_or(1);
        let pad = width.saturating_sub(cell.chars().count());
        out.push(' ');
        out.push_str(cell);
        for _ in 0..pad {
            out.push(' ');
        }
        out.push_str(" |");
    }
    out.push('\n');
}

/// Extracts ordered `(parameter_name, values)` pairs from a JSON specification object.
///
/// Accepts either a direct map `{"os": ["linux", "win"], "tls": [true, false]}` or a
/// wrapped object `{"parameters": {"os": [...], "tls": [...]}}`.
pub fn parse_matrix_spec(spec: &JsonValue) -> Result<Vec<(String, Vec<JsonValue>)>, CoreError> {
    let Some(map) = spec.as_object() else {
        return Err(CoreError::InvalidJson(
            "matrix spec must be a JSON object mapping parameter names to value arrays".to_string(),
        ));
    };
    if map.is_empty() {
        return Err(CoreError::MalformedConfig(format!(
            "matrix spec must contain 1..={MAX_PARAMETERS} parameters (got 0)"
        )));
    }

    let target_map = if map.values().all(|v| v.as_array().is_some()) {
        map
    } else if let Some(inner) = map.get("parameters").and_then(JsonValue::as_object) {
        inner
    } else {
        return Err(CoreError::InvalidJson(
            "matrix spec values must be non-empty JSON arrays of parameter domain values"
                .to_string(),
        ));
    };

    let mut params = Vec::with_capacity(target_map.len());
    for (name, val) in target_map {
        let Some(arr) = val.as_array() else {
            return Err(CoreError::InvalidJson(format!(
                "parameter '{name}' must map to a JSON array of values"
            )));
        };
        params.push((name.clone(), arr.to_vec()));
    }
    Ok(params)
}

/// Generates a deterministic IPOG $t$-way covering array for `params`.
///
/// - `params`: `1..=16` ordered `(name, values)` pairs, each with `1..=12` distinct values.
/// - `strength`: interaction strength $t \in 1..=3$ (automatically clamped to `params.len()`).
/// - `seed`: SplitMix64 seed used for deterministic tie-breaking and wildcard completion.
pub fn generate_covering_array(
    params: Vec<(String, Vec<JsonValue>)>,
    strength: usize,
    seed: u64,
) -> Result<CoveringArray, CoreError> {
    if !(1..=MAX_STRENGTH).contains(&strength) {
        return Err(CoreError::MalformedConfig(format!(
            "strength must be in 1..={MAX_STRENGTH} (got {strength})"
        )));
    }
    if params.is_empty() || params.len() > MAX_PARAMETERS {
        return Err(CoreError::MalformedConfig(format!(
            "parameter count must be in 1..={MAX_PARAMETERS} (got {})",
            params.len()
        )));
    }

    let mut cleaned: Vec<(String, Vec<JsonValue>)> = Vec::with_capacity(params.len());
    for (raw_name, raw_values) in params {
        let name = raw_name.trim().to_string();
        if name.is_empty() {
            return Err(CoreError::MalformedConfig(
                "parameter name must not be empty".to_string(),
            ));
        }
        if cleaned.iter().any(|(existing, _)| existing == &name) {
            return Err(CoreError::MalformedConfig(format!(
                "duplicate parameter name '{name}'"
            )));
        }
        let mut deduped: Vec<JsonValue> = Vec::with_capacity(raw_values.len());
        for v in raw_values {
            if !deduped.contains(&v) {
                deduped.push(v);
            }
        }
        if deduped.is_empty() || deduped.len() > MAX_VALUES_PER_PARAM {
            return Err(CoreError::MalformedConfig(format!(
                "parameter '{name}' must have 1..={MAX_VALUES_PER_PARAM} distinct values (got {})",
                deduped.len()
            )));
        }
        cleaned.push((name, deduped));
    }

    let k = cleaned.len();
    let eff_strength = strength.min(k);

    let mut full_cartesian_rows: u64 = 1;
    for (_, vals) in &cleaned {
        full_cartesian_rows = full_cartesian_rows.saturating_mul(vals.len() as u64);
    }

    // IPOG Step 0: Order parameters by non-increasing domain size (tie-broken by original index).
    let mut order: Vec<usize> = (0..k).collect();
    order.sort_by(|&a, &b| {
        let len_b = cleaned.get(b).map_or(0, |p| p.1.len());
        let len_a = cleaned.get(a).map_or(0, |p| p.1.len());
        len_b.cmp(&len_a).then_with(|| a.cmp(&b))
    });

    let domains: Vec<usize> = order
        .iter()
        .map(|&orig_idx| cleaned.get(orig_idx).map_or(1, |p| p.1.len()))
        .collect();

    let mut rng = SplitMix64::new(seed);

    // IPOG Step 1: Full Cartesian seed over the first `eff_strength` sorted parameters.
    let mut table = initial_cartesian_seed(&domains, eff_strength, k);

    // IPOG Step 2: Extend one parameter at a time via Horizontal + Vertical Growth.
    for param_idx in eff_strength..k {
        ipog_extend_parameter(&mut table, param_idx, eff_strength, &domains, &mut rng);
    }

    // IPOG Step 3: Deterministically fill any remaining wildcard (`None`) cells.
    let mut concrete_sorted: Vec<Vec<usize>> = Vec::with_capacity(table.len());
    for row in table {
        let mut filled = Vec::with_capacity(k);
        for (col, cell) in row.into_iter().enumerate() {
            let dom = domains.get(col).copied().unwrap_or(1).max(1);
            let chosen = cell.unwrap_or_else(|| (rng.next_u64() as usize) % dom);
            filled.push(chosen);
        }
        concrete_sorted.push(filled);
    }

    // Map internal sorted columns back to original parameter order.
    let mut concrete_orig: Vec<Vec<usize>> = Vec::with_capacity(concrete_sorted.len());
    let orig_domains: Vec<usize> = cleaned.iter().map(|(_, v)| v.len()).collect();
    for sorted_row in &concrete_sorted {
        let mut orig_row = vec![0usize; k];
        for (sorted_col, &orig_col) in order.iter().enumerate() {
            if let (Some(dst), Some(&val)) =
                (orig_row.get_mut(orig_col), sorted_row.get(sorted_col))
            {
                *dst = val;
            }
        }
        concrete_orig.push(orig_row);
    }

    // Independently verify t-tuple coverage across all C(k, eff_strength) subsets.
    let (total_tuples, covered_tuples) =
        verify_tuple_coverage(&concrete_orig, &orig_domains, eff_strength);

    let parameters: Vec<String> = cleaned.iter().map(|(name, _)| name.clone()).collect();
    let mut rows: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(concrete_orig.len());
    for orig_row in &concrete_orig {
        let mut map = BTreeMap::new();
        for (col, (name, vals)) in cleaned.iter().enumerate() {
            if let Some(&val_idx) = orig_row.get(col)
                && let Some(val) = vals.get(val_idx)
            {
                map.insert(name.clone(), val.clone());
            }
        }
        rows.push(map);
    }

    let denom = (rows.len().max(1)) as f64;
    let raw_ratio = (full_cartesian_rows as f64) / denom;
    let compression_ratio = (raw_ratio * 10_000.0).round() / 10_000.0;

    Ok(CoveringArray {
        strength: eff_strength,
        parameters,
        total_tuples,
        covered_tuples,
        full_cartesian_rows,
        compression_ratio,
        rows,
    })
}

/// Small `(t - 1)`-subset of preceding parameter indices (at most 2 columns since $t \le 3$).
#[derive(Debug, Clone, Copy)]
struct PrefixSubset {
    cols: [usize; 2],
    len: usize,
    radix_product: usize,
}

impl PrefixSubset {
    fn slice(&self) -> &[usize] {
        &self.cols[..self.len]
    }

    fn encode_from_row(&self, row: &[Option<usize>], domains: &[usize]) -> Option<usize> {
        let mut idx = 0usize;
        for &c in self.slice() {
            let v = (*row.get(c)?)?;
            let dom = domains.get(c).copied().unwrap_or(1);
            idx = idx * dom + v;
        }
        Some(idx)
    }

    fn decode(&self, mut comb: usize, domains: &[usize]) -> [(usize, usize); 2] {
        let mut out = [(0usize, 0usize); 2];
        for pos in (0..self.len).rev() {
            let col = self.cols[pos];
            let dom = domains.get(col).copied().unwrap_or(1).max(1);
            out[pos] = (col, comb % dom);
            comb /= dom;
        }
        out
    }
}

fn enumerate_prefix_subsets(limit: usize, sub_len: usize, domains: &[usize]) -> Vec<PrefixSubset> {
    let mut out = Vec::new();
    match sub_len {
        0 => out.push(PrefixSubset {
            cols: [0, 0],
            len: 0,
            radix_product: 1,
        }),
        1 => {
            for c0 in 0..limit {
                let d0 = domains.get(c0).copied().unwrap_or(1);
                out.push(PrefixSubset {
                    cols: [c0, 0],
                    len: 1,
                    radix_product: d0,
                });
            }
        }
        2 => {
            for c0 in 0..limit {
                let d0 = domains.get(c0).copied().unwrap_or(1);
                for c1 in (c0 + 1)..limit {
                    let d1 = domains.get(c1).copied().unwrap_or(1);
                    out.push(PrefixSubset {
                        cols: [c0, c1],
                        len: 2,
                        radix_product: d0 * d1,
                    });
                }
            }
        }
        _ => {}
    }
    out
}

fn initial_cartesian_seed(
    domains: &[usize],
    eff_strength: usize,
    total_cols: usize,
) -> Vec<Vec<Option<usize>>> {
    let mut total_rows = 1usize;
    for &d in domains.iter().take(eff_strength) {
        total_rows = total_rows.saturating_mul(d);
    }

    let mut rows = Vec::with_capacity(total_rows);
    for mut r in 0..total_rows {
        let mut row = vec![None; total_cols];
        for col in (0..eff_strength).rev() {
            let d = domains.get(col).copied().unwrap_or(1).max(1);
            if let Some(cell) = row.get_mut(col) {
                *cell = Some(r % d);
            }
            r /= d;
        }
        rows.push(row);
    }
    rows
}

struct StepTracker<'a> {
    param_idx: usize,
    d_i: usize,
    subsets: Vec<PrefixSubset>,
    domains: &'a [usize],
    covered: Vec<Vec<bool>>,
    remaining_uncovered: usize,
}

impl<'a> StepTracker<'a> {
    fn new(param_idx: usize, eff_strength: usize, domains: &'a [usize]) -> Self {
        let d_i = domains.get(param_idx).copied().unwrap_or(1).max(1);
        let subsets = enumerate_prefix_subsets(param_idx, eff_strength.saturating_sub(1), domains);

        let mut covered = Vec::with_capacity(subsets.len());
        let mut remaining_uncovered = 0usize;
        for sub in &subsets {
            let slots = sub.radix_product * d_i;
            covered.push(vec![false; slots]);
            remaining_uncovered += slots;
        }

        Self {
            param_idx,
            d_i,
            subsets,
            domains,
            covered,
            remaining_uncovered,
        }
    }

    fn candidate_gain(&self, row: &[Option<usize>], cand: usize) -> usize {
        if self.remaining_uncovered == 0 {
            return 0;
        }
        let mut gain = 0usize;
        for (s_idx, sub) in self.subsets.iter().enumerate() {
            if let Some(comb) = sub.encode_from_row(row, self.domains)
                && self
                    .covered
                    .get(s_idx)
                    .and_then(|sub_cov| sub_cov.get(comb * self.d_i + cand))
                    == Some(&false)
            {
                gain += 1;
            }
        }
        gain
    }

    fn choose_best_value(&self, row: &[Option<usize>], rng: &mut SplitMix64) -> usize {
        let mut best_val = 0usize;
        let mut best_gain = 0usize;
        let mut best_tie = 0u64;

        for cand in 0..self.d_i {
            let gain = self.candidate_gain(row, cand);
            let tie = rng.next_u64();
            if cand == 0 || gain > best_gain || (gain == best_gain && tie > best_tie) {
                best_val = cand;
                best_gain = gain;
                best_tie = tie;
            }
        }
        best_val
    }

    fn mark_row(&mut self, row: &[Option<usize>]) {
        let Some(Some(v_i)) = row.get(self.param_idx).copied() else {
            return;
        };
        for (s_idx, sub) in self.subsets.iter().enumerate() {
            if let Some(comb) = sub.encode_from_row(row, self.domains)
                && let Some(sub_cov) = self.covered.get_mut(s_idx)
                && let Some(slot) = sub_cov.get_mut(comb * self.d_i + v_i)
                && !*slot
            {
                *slot = true;
                self.remaining_uncovered = self.remaining_uncovered.saturating_sub(1);
            }
        }
    }

    fn is_covered(&self, s_idx: usize, comb: usize, v_i: usize) -> bool {
        self.covered
            .get(s_idx)
            .and_then(|c| c.get(comb * self.d_i + v_i))
            .copied()
            .unwrap_or(true)
    }

    fn place_vertical_tuple(
        &mut self,
        table: &mut Vec<Vec<Option<usize>>>,
        req_slice: &[(usize, usize)],
        v_i: usize,
    ) {
        if let Some(r_idx) = find_compatible_row(table, req_slice, self.param_idx, v_i) {
            if let Some(row) = table.get_mut(r_idx) {
                assign_tuple_to_row(row, req_slice, self.param_idx, v_i);
                self.mark_row(row);
            }
            return;
        }

        let mut new_row = vec![None; self.domains.len()];
        assign_tuple_to_row(&mut new_row, req_slice, self.param_idx, v_i);
        self.mark_row(&new_row);
        table.push(new_row);
    }
}

fn ipog_extend_parameter(
    table: &mut Vec<Vec<Option<usize>>>,
    param_idx: usize,
    eff_strength: usize,
    domains: &[usize],
    rng: &mut SplitMix64,
) {
    let mut tracker = StepTracker::new(param_idx, eff_strength, domains);

    for row in table.iter_mut() {
        let best_val = tracker.choose_best_value(row, rng);
        if let Some(cell) = row.get_mut(param_idx) {
            *cell = Some(best_val);
        }
        tracker.mark_row(row);
    }

    if tracker.remaining_uncovered == 0 {
        return;
    }

    for s_idx in 0..tracker.subsets.len() {
        let Some(sub) = tracker.subsets.get(s_idx).copied() else {
            continue;
        };
        for comb in 0..sub.radix_product {
            for v_i in 0..tracker.d_i {
                if tracker.remaining_uncovered == 0 {
                    return;
                }
                if tracker.is_covered(s_idx, comb, v_i) {
                    continue;
                }
                let req_pairs = sub.decode(comb, domains);
                tracker.place_vertical_tuple(table, &req_pairs[..sub.len], v_i);
            }
        }
    }
}

fn find_compatible_row(
    table: &[Vec<Option<usize>>],
    req_slice: &[(usize, usize)],
    param_idx: usize,
    v_i: usize,
) -> Option<usize> {
    table.iter().position(|row| {
        let i_ok = row
            .get(param_idx)
            .copied()
            .flatten()
            .is_none_or(|v| v == v_i);
        i_ok && req_slice
            .iter()
            .all(|&(col, req_v)| row.get(col).copied().flatten().is_none_or(|v| v == req_v))
    })
}

fn assign_tuple_to_row(
    row: &mut [Option<usize>],
    req_slice: &[(usize, usize)],
    param_idx: usize,
    v_i: usize,
) {
    for &(col, req_v) in req_slice {
        if let Some(cell) = row.get_mut(col) {
            *cell = Some(req_v);
        }
    }
    if let Some(cell) = row.get_mut(param_idx) {
        *cell = Some(v_i);
    }
}

fn verify_tuple_coverage(
    rows: &[Vec<usize>],
    domains: &[usize],
    strength: usize,
) -> (usize, usize) {
    let k = domains.len();
    let mut total = 0usize;
    let mut covered = 0usize;

    match strength {
        1 => {
            for c0 in 0..k {
                let d0 = domains.get(c0).copied().unwrap_or(1);
                total += d0;
                let mut seen = vec![false; d0];
                for row in rows {
                    if let Some(&v0) = row.get(c0)
                        && let Some(slot) = seen.get_mut(v0)
                    {
                        *slot = true;
                    }
                }
                covered += seen.into_iter().filter(|&x| x).count();
            }
        }
        2 => {
            for c0 in 0..k {
                let d0 = domains.get(c0).copied().unwrap_or(1);
                for c1 in (c0 + 1)..k {
                    let d1 = domains.get(c1).copied().unwrap_or(1);
                    let slots = d0 * d1;
                    total += slots;
                    let mut seen = vec![false; slots];
                    for row in rows {
                        if let (Some(&v0), Some(&v1)) = (row.get(c0), row.get(c1))
                            && let Some(slot) = seen.get_mut(v0 * d1 + v1)
                        {
                            *slot = true;
                        }
                    }
                    covered += seen.into_iter().filter(|&x| x).count();
                }
            }
        }
        3 => {
            for c0 in 0..k {
                let d0 = domains.get(c0).copied().unwrap_or(1);
                for c1 in (c0 + 1)..k {
                    let d1 = domains.get(c1).copied().unwrap_or(1);
                    for c2 in (c1 + 1)..k {
                        let d2 = domains.get(c2).copied().unwrap_or(1);
                        let slots = d0 * d1 * d2;
                        total += slots;
                        let mut seen = vec![false; slots];
                        for row in rows {
                            if let (Some(&v0), Some(&v1), Some(&v2)) =
                                (row.get(c0), row.get(c1), row.get(c2))
                                && let Some(slot) = seen.get_mut((v0 * d1 + v1) * d2 + v2)
                            {
                                *slot = true;
                            }
                        }
                        covered += seen.into_iter().filter(|&x| x).count();
                    }
                }
            }
        }
        _ => {}
    }

    (total, covered)
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    #[test]
    fn pairwise_ipog_covers_100_percent_of_2way_tuples_with_compression() {
        // 4 ternary parameters (3^4 = 81 Cartesian rows; C(4,2) * 9 = 54 pairwise tuples)
        let spec = parse_json(
            r#"{
                "browser": ["chrome", "firefox", "safari"],
                "os": ["linux", "macos", "windows"],
                "protocol": ["http1", "http2", "http3"],
                "storage": ["memory", "sqlite", "postgres"]
            }"#,
        )
        .unwrap();
        let params = parse_matrix_spec(&spec).unwrap();
        let ca = generate_covering_array(params.clone(), 2, DEFAULT_SEED).unwrap();

        assert_eq!(ca.strength, 2);
        assert_eq!(ca.full_cartesian_rows, 81);
        assert_eq!(ca.total_tuples, 54);
        assert_eq!(ca.covered_tuples, 54);
        assert!(
            ca.rows.len() <= 13,
            "expected compact pairwise array (<=13 rows), got {}",
            ca.rows.len()
        );
        assert!(ca.compression_ratio > 6.0);

        // Deterministic across identical seeds
        let ca_repeat = generate_covering_array(params, 2, DEFAULT_SEED).unwrap();
        assert_eq!(ca, ca_repeat);

        let md = ca.to_markdown_table();
        assert!(md.contains("| # "));
        assert!(md.contains("covering 54/54 2-way tuples (vs 81 Cartesian rows)"));
    }

    #[test]
    fn three_way_mixed_radix_ipog_covers_100_percent_of_3way_tuples() {
        // Mixed radices: 4 x 3 x 3 x 2 x 2 x 2 = 288 Cartesian rows
        let spec = parse_json(
            r#"{
                "auth": ["none", "api_key", "oauth", "mtls"],
                "region": ["us", "eu", "apac"],
                "runtime": ["rust", "python", "node"],
                "cache": [true, false],
                "compression": ["gzip", "zstd"],
                "retries": [0, 3]
            }"#,
        )
        .unwrap();
        let params = parse_matrix_spec(&spec).unwrap();
        let ca = generate_covering_array(params, 3, 0xCAFE_BABE_1234_5678).unwrap();

        assert_eq!(ca.strength, 3);
        assert_eq!(ca.full_cartesian_rows, 288);
        assert_eq!(ca.covered_tuples, ca.total_tuples);
        assert!(ca.total_tuples > 200);
        assert!(
            ca.rows.len() < 70,
            "expected strong 3-way compression (<70 vs 288), got {}",
            ca.rows.len()
        );

        let json = ca.to_json();
        assert_eq!(json.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(json.get("coveredTuples"), json.get("totalTuples"));
    }

    #[test]
    fn one_way_and_clamped_single_parameter_and_bounds_validation() {
        let single_spec = parse_json(r#"{"mode": ["fast", "balanced", "strict"]}"#).unwrap();
        let single_params = parse_matrix_spec(&single_spec).unwrap();
        // Strength 3 clamped to params.len() == 1
        let single_ca = generate_covering_array(single_params, 3, DEFAULT_SEED).unwrap();
        assert_eq!(single_ca.strength, 1);
        assert_eq!(single_ca.total_tuples, 3);
        assert_eq!(single_ca.covered_tuples, 3);
        assert_eq!(single_ca.rows.len(), 3);

        // 1-way covering array on 3 parameters has max(d_i) rows
        let multi_spec =
            parse_json(r#"{"a": [1, 2, 3, 4], "b": ["x", "y"], "c": [true, false]}"#).unwrap();
        let multi_ca =
            generate_covering_array(parse_matrix_spec(&multi_spec).unwrap(), 1, DEFAULT_SEED)
                .unwrap();
        assert_eq!(multi_ca.strength, 1);
        assert_eq!(multi_ca.total_tuples, 8);
        assert_eq!(multi_ca.covered_tuples, 8);
        assert_eq!(multi_ca.rows.len(), 4);

        // Invalid bounds are rejected fail-closed
        assert!(
            generate_covering_array(
                vec![("a".to_string(), vec![JsonValue::Int(1)])],
                0,
                DEFAULT_SEED
            )
            .is_err()
        );
        assert!(
            generate_covering_array(
                vec![("a".to_string(), vec![JsonValue::Int(1)])],
                4,
                DEFAULT_SEED
            )
            .is_err()
        );
        assert!(generate_covering_array(Vec::new(), 2, DEFAULT_SEED).is_err());
        assert!(
            generate_covering_array(vec![("empty".to_string(), Vec::new())], 2, DEFAULT_SEED)
                .is_err()
        );
        let too_many_vals: Vec<JsonValue> = (0..13).map(JsonValue::Int).collect();
        assert!(
            generate_covering_array(vec![("big".to_string(), too_many_vals)], 2, DEFAULT_SEED)
                .is_err()
        );
    }
}
