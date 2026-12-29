//! 26-Family Latent Primitives Prerequisite DAG (`templates/primitives.json` v1.4),
//! `PrimitiveCode(u16)` hex addressing, `PrimitiveSet([u64; 4])` 256-bit algebra,
//! topological Kahn acyclicity verifier, and bisociative low-co-occurrence sampler.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;

use crate::CortexError;

/// Hex-addressed 16-bit primitive coordinate (`high byte` = family `0x01..=0x1A`,
/// `low byte` = node index `0x00..=0xFF`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PrimitiveCode(pub u16);

impl PrimitiveCode {
    pub const MIN_FAMILY: u8 = 0x01;
    pub const MAX_FAMILY: u8 = 0x1A;

    #[inline]
    #[must_use]
    pub const fn family(self) -> u8 {
        (self.0 >> 8) as u8
    }

    #[inline]
    #[must_use]
    pub const fn node_index(self) -> u8 {
        (self.0 & 0x00FF) as u8
    }

    #[inline]
    #[must_use]
    pub const fn is_valid_family(self) -> bool {
        let fam = self.family();
        fam >= Self::MIN_FAMILY && fam <= Self::MAX_FAMILY
    }

    /// Parses `"0xHHNN"` or `"0XHHNN"` into a [`PrimitiveCode`].
    #[must_use]
    pub fn from_hex_str(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))?;
        if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u16::from_str_radix(hex, 16).ok().map(Self)
    }

    #[must_use]
    pub fn to_hex_string(self) -> String {
        format!("0x{:04X}", self.0)
    }
}

impl fmt::Display for PrimitiveCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X}", self.0)
    }
}

/// 256-bit dense capability bitmask (`32` bytes, `0..=255` bit indices).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PrimitiveSet(pub [u64; 4]);

impl PrimitiveSet {
    pub const EMPTY: Self = Self([0; 4]);

    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub const fn insert(&mut self, bit_index: u8) {
        let lane = (bit_index >> 6) as usize;
        let shift = bit_index & 63;
        self.0[lane] |= 1u64 << shift;
    }

    #[inline]
    pub const fn remove(&mut self, bit_index: u8) {
        let lane = (bit_index >> 6) as usize;
        let shift = bit_index & 63;
        self.0[lane] &= !(1u64 << shift);
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, bit_index: u8) -> bool {
        let lane = (bit_index >> 6) as usize;
        let shift = bit_index & 63;
        (self.0[lane] & (1u64 << shift)) != 0
    }

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    #[inline]
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    #[inline]
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self([
            self.0[0] & !other.0[0],
            self.0[1] & !other.0[1],
            self.0[2] & !other.0[2],
            self.0[3] & !other.0[3],
        ])
    }

    #[inline]
    #[must_use]
    pub const fn satisfies_prereqs(self, required: Self) -> bool {
        (self.0[0] & required.0[0]) == required.0[0]
            && (self.0[1] & required.0[1]) == required.0[1]
            && (self.0[2] & required.0[2]) == required.0[2]
            && (self.0[3] & required.0[3]) == required.0[3]
    }

    #[inline]
    #[must_use]
    pub const fn count_ones(self) -> u32 {
        self.0[0].count_ones()
            + self.0[1].count_ones()
            + self.0[2].count_ones()
            + self.0[3].count_ones()
    }

    /// Returns all active bit indices `0..=255` in ascending order.
    #[must_use]
    pub fn iter_bits(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.count_ones() as usize);
        for (lane_idx, &word) in self.0.iter().enumerate() {
            let mut rem = word;
            let base = (lane_idx as u8) << 6;
            while rem != 0 {
                let tz = rem.trailing_zeros() as u8;
                out.push(base + tz);
                rem &= rem - 1;
            }
        }
        out
    }

    /// Encodes into a 32-byte little-endian array for `cortex.bin`.
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (idx, &lane) in self.0.iter().enumerate() {
            let start = idx * 8;
            out[start..start + 8].copy_from_slice(&lane.to_le_bytes());
        }
        out
    }

    /// Decodes from a 32-byte little-endian array.
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut lanes = [0u64; 4];
        for (idx, lane) in lanes.iter_mut().enumerate() {
            let start = idx * 8;
            let mut word = [0u8; 8];
            word.copy_from_slice(&bytes[start..start + 8]);
            *lane = u64::from_le_bytes(word);
        }
        Self(lanes)
    }

    /// Samples two low-co-occurrence active bits belonging to distinct high-byte families
    /// (`0x01..=0x1A`) for `SessionTypestate::Diverge` bisociative concept blending.
    #[must_use]
    pub fn sample_bisociative_pair(
        self,
        dag: &PrimitivesDag,
        co_occurrence: &BTreeMap<(u8, u8), u32>,
        seed: u64,
    ) -> Option<(u8, u8)> {
        let active: Vec<(u8, u8)> = self
            .iter_bits()
            .into_iter()
            .filter_map(|bit| dag.node_by_bit(bit).map(|n| (bit, n.code.family())))
            .filter(|(_, fam)| {
                (*fam >= PrimitiveCode::MIN_FAMILY) && (*fam <= PrimitiveCode::MAX_FAMILY)
            })
            .collect();

        type BisociativeCandidate = ((u32, u8, u64), (u8, u8));
        let mut best: Option<BisociativeCandidate> = None;
        for (idx, &(bit_a, fam_a)) in active.iter().enumerate() {
            for &(bit_b, fam_b) in active.get(idx + 1..).unwrap_or(&[]) {
                if fam_a == fam_b {
                    continue;
                }
                let co = lookup_co_occurrence(co_occurrence, bit_a, bit_b);
                let adjacent_penalty = u8::from(fam_a.abs_diff(fam_b) <= 1);
                let tie = splitmix64(seed ^ ((u64::from(bit_a) << 8) | u64::from(bit_b)));
                let rank = (co, adjacent_penalty, tie);
                if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                    best = Some((rank, (bit_a, bit_b)));
                }
            }
        }
        best.map(|(_, pair)| pair)
    }
}

fn lookup_co_occurrence(map: &BTreeMap<(u8, u8), u32>, a: u8, b: u8) -> u32 {
    let lo = a.min(b);
    let hi = a.max(b);
    map.get(&(lo, hi))
        .copied()
        .or_else(|| map.get(&(hi, lo)).copied())
        .unwrap_or(0)
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Target enforcement modality for an atomic capability node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnforcementModality {
    HardGate,
    JitCard,
    DivergeScaffold,
    EvalRubric,
}

impl EnforcementModality {
    #[must_use]
    pub fn from_str_tag(raw: &str) -> Option<Self> {
        match raw.trim() {
            "hard_gate" => Some(Self::HardGate),
            "jit_card" => Some(Self::JitCard),
            "diverge_scaffold" => Some(Self::DivergeScaffold),
            "eval_rubric" => Some(Self::EvalRubric),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardGate => "hard_gate",
            Self::JitCard => "jit_card",
            Self::DivergeScaffold => "diverge_scaffold",
            Self::EvalRubric => "eval_rubric",
        }
    }
}

/// Validated node in the 26-family Latent Primitives DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimitiveNode {
    pub slug: String,
    pub code: PrimitiveCode,
    pub bit_index: u8,
    pub family: String,
    pub modality: EnforcementModality,
    pub prereqs: Vec<String>,
    pub direct_prereq_mask: PrimitiveSet,
    pub transitive_prereq_mask: PrimitiveSet,
    pub invariant: String,
    pub subtle_failure_modes: Vec<String>,
    pub jit_trigger_id: String,
    pub compiled_gate_ids: Vec<String>,
}

/// Knowledge Space Theory prerequisite DAG loaded from `templates/primitives.json` (`v1.4`).
#[derive(Debug, Clone)]
pub struct PrimitivesDag {
    schema_version: String,
    nodes_by_slug: BTreeMap<String, PrimitiveNode>,
    slug_by_code: BTreeMap<PrimitiveCode, String>,
    slug_by_bit: BTreeMap<u8, String>,
    topological_order: Vec<String>,
    all_mask: PrimitiveSet,
}

impl PrimitivesDag {
    /// Parses and validates `templates/primitives.json` (`v1.4`):
    /// - hex codes within families `0x01..=0x1A` and globally unique,
    /// - unique `bitIndex` in `0..=255`,
    /// - zero dangling `prereqs`,
    /// - Kahn topological sort acyclicity + transitive prerequisite bitmask closure.
    pub fn from_json_str(raw: &str) -> Result<Self, CortexError> {
        let root = parse_json(raw)?;
        let Some(root_obj) = root.as_object() else {
            return Err(CortexError::InvalidSchema(
                "primitives.json root must be a JSON object".to_string(),
            ));
        };
        let schema_version = root_obj
            .get("schemaVersion")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        if !schema_version.starts_with("1.4") {
            return Err(CortexError::InvalidSchema(format!(
                "expected primitives.json schemaVersion 1.4.x, got '{schema_version}'"
            )));
        }
        let Some(prims_obj) = root_obj.get("primitives").and_then(JsonValue::as_object) else {
            return Err(CortexError::InvalidSchema(
                "primitives.json missing 'primitives' object".to_string(),
            ));
        };
        if prims_obj.is_empty() {
            return Err(CortexError::InvalidSchema(
                "primitives.json 'primitives' cannot be empty".to_string(),
            ));
        }

        let mut nodes_by_slug = BTreeMap::new();
        let mut slug_by_code = BTreeMap::new();
        let mut slug_by_bit = BTreeMap::new();
        let mut all_mask = PrimitiveSet::EMPTY;

        for (slug, val) in prims_obj {
            let node = parse_single_primitive(slug, val)?;
            if let Some(prev) = slug_by_code.insert(node.code, slug.clone()) {
                return Err(CortexError::InvalidSchema(format!(
                    "duplicate PrimitiveCode {} between '{prev}' and '{slug}'",
                    node.code
                )));
            }
            if let Some(prev) = slug_by_bit.insert(node.bit_index, slug.clone()) {
                return Err(CortexError::InvalidSchema(format!(
                    "duplicate bitIndex {} between '{prev}' and '{slug}'",
                    node.bit_index
                )));
            }
            all_mask.insert(node.bit_index);
            nodes_by_slug.insert(slug.clone(), node);
        }

        let topological_order = verify_prereqs_and_kahn_sort(&mut nodes_by_slug)?;

        Ok(Self {
            schema_version,
            nodes_by_slug,
            slug_by_code,
            slug_by_bit,
            topological_order,
            all_mask,
        })
    }

    /// Loads `templates/primitives.json` from compiled-in `interlinked_core::registry::Registry`
    /// assets or repository disk fallback.
    pub fn load_embedded() -> Result<Self, CortexError> {
        let raw = load_kit_template_asset("templates/primitives.json")?;
        Self::from_json_str(&raw)
    }

    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes_by_slug.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes_by_slug.is_empty()
    }

    #[must_use]
    pub fn all_mask(&self) -> PrimitiveSet {
        self.all_mask
    }

    #[must_use]
    pub fn topological_order(&self) -> &[String] {
        &self.topological_order
    }

    #[must_use]
    pub fn nodes(&self) -> &BTreeMap<String, PrimitiveNode> {
        &self.nodes_by_slug
    }

    #[must_use]
    pub fn get_by_slug(&self, slug: &str) -> Option<&PrimitiveNode> {
        self.nodes_by_slug.get(slug)
    }

    #[must_use]
    pub fn node_by_code(&self, code: PrimitiveCode) -> Option<&PrimitiveNode> {
        let slug = self.slug_by_code.get(&code)?;
        self.nodes_by_slug.get(slug)
    }

    #[must_use]
    pub fn node_by_bit(&self, bit_index: u8) -> Option<&PrimitiveNode> {
        let slug = self.slug_by_bit.get(&bit_index)?;
        self.nodes_by_slug.get(slug)
    }
}

pub(crate) fn load_kit_template_asset(rel_posix: &str) -> Result<String, CortexError> {
    let default_reg = Registry::open_default();
    if let Some(text) = default_reg.get_file(rel_posix) {
        return Ok(text);
    }
    let embedded_only =
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-cortex-embedded"));
    if let Some(text) = embedded_only.get_file(rel_posix) {
        return Ok(text);
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for anc in manifest_dir.ancestors() {
        let candidate = anc.join(rel_posix);
        if candidate.is_file() {
            return fs::read_to_string(candidate).map_err(CortexError::Io);
        }
    }
    let local = Path::new(rel_posix);
    if local.is_file() {
        return fs::read_to_string(local).map_err(CortexError::Io);
    }
    Err(CortexError::InvalidSchema(format!(
        "required asset '{rel_posix}' not found in registry or workspace"
    )))
}

fn parse_single_primitive(slug: &str, val: &JsonValue) -> Result<PrimitiveNode, CortexError> {
    if slug.trim().is_empty() {
        return Err(CortexError::InvalidSchema(
            "primitive slug cannot be empty".to_string(),
        ));
    }
    let Some(obj) = val.as_object() else {
        return Err(CortexError::InvalidSchema(format!(
            "primitive '{slug}' must be a JSON object"
        )));
    };
    let code_raw = require_non_empty_str(obj, "code", slug)?;
    let Some(code) = PrimitiveCode::from_hex_str(code_raw) else {
        return Err(CortexError::InvalidSchema(format!(
            "primitive '{slug}' has invalid hex code '{code_raw}'"
        )));
    };
    if !code.is_valid_family() {
        return Err(CortexError::InvalidSchema(format!(
            "primitive '{slug}' code {code} outside families 0x01..=0x1A"
        )));
    }

    let bit_i64 = obj
        .get("bitIndex")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            CortexError::InvalidSchema(format!("primitive '{slug}' missing integer 'bitIndex'"))
        })?;
    let bit_index = u8::try_from(bit_i64).map_err(|_| {
        CortexError::InvalidSchema(format!(
            "primitive '{slug}' bitIndex {bit_i64} outside 0..=255"
        ))
    })?;

    let family = require_non_empty_str(obj, "family", slug)?.to_string();
    let modality_raw = require_non_empty_str(obj, "modality", slug)?;
    let Some(modality) = EnforcementModality::from_str_tag(modality_raw) else {
        return Err(CortexError::InvalidSchema(format!(
            "primitive '{slug}' has unknown modality '{modality_raw}'"
        )));
    };
    let invariant = require_non_empty_str(obj, "invariant", slug)?.to_string();
    let prereqs = parse_string_array(obj, "prereqs", slug, true)?;
    let subtle_failure_modes = parse_string_array(obj, "subtleFailureModes", slug, false)?;
    let jit_trigger_id = obj
        .get("jitTriggerId")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let compiled_gate_ids = parse_string_array(obj, "compiledGateIds", slug, false)?;

    Ok(PrimitiveNode {
        slug: slug.to_string(),
        code,
        bit_index,
        family,
        modality,
        prereqs,
        direct_prereq_mask: PrimitiveSet::EMPTY,
        transitive_prereq_mask: PrimitiveSet::EMPTY,
        invariant,
        subtle_failure_modes,
        jit_trigger_id,
        compiled_gate_ids,
    })
}

pub(crate) fn require_non_empty_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, CortexError> {
    let val = obj
        .get(field)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if val.is_empty() {
        Err(CortexError::InvalidSchema(format!(
            "'{ctx}' missing non-empty string field '{field}'"
        )))
    } else {
        Ok(val)
    }
}

pub(crate) fn parse_string_array(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
    required: bool,
) -> Result<Vec<String>, CortexError> {
    let Some(val) = obj.get(field) else {
        return if required {
            Err(CortexError::InvalidSchema(format!(
                "'{ctx}' missing array field '{field}'"
            )))
        } else {
            Ok(Vec::new())
        };
    };
    let Some(items) = val.as_array() else {
        return Err(CortexError::InvalidSchema(format!(
            "'{ctx}' field '{field}' must be an array"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(CortexError::InvalidSchema(format!(
                "'{ctx}' field '{field}' must contain only strings"
            )));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

type PrereqGraph = (BTreeMap<String, usize>, BTreeMap<String, Vec<String>>);

fn verify_prereqs_and_kahn_sort(
    nodes: &mut BTreeMap<String, PrimitiveNode>,
) -> Result<Vec<String>, CortexError> {
    let (in_degree, dependents) = build_prereq_graph(nodes)?;
    let topo = run_kahn_sort(in_degree, &dependents, nodes.len())?;
    populate_transitive_prereq_masks(nodes, &topo);
    Ok(topo)
}

fn build_prereq_graph(nodes: &BTreeMap<String, PrimitiveNode>) -> Result<PrereqGraph, CortexError> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (slug, node) in nodes {
        let mut unique_prereqs = BTreeSet::new();
        for prereq in &node.prereqs {
            if prereq == slug {
                return Err(CortexError::DagCycle(vec![slug.clone()]));
            }
            if !nodes.contains_key(prereq) {
                return Err(CortexError::DanglingPrerequisite {
                    node: slug.clone(),
                    missing_prereq: prereq.clone(),
                });
            }
            if unique_prereqs.insert(prereq.clone()) {
                dependents
                    .entry(prereq.clone())
                    .or_default()
                    .push(slug.clone());
            }
        }
        in_degree.insert(slug.clone(), unique_prereqs.len());
    }
    Ok((in_degree, dependents))
}

fn run_kahn_sort(
    mut in_degree: BTreeMap<String, usize>,
    dependents: &BTreeMap<String, Vec<String>>,
    expected_len: usize,
) -> Result<Vec<String>, CortexError> {
    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(slug, _)| slug.clone())
        .collect();

    let mut topo = Vec::with_capacity(expected_len);
    while let Some(curr) = ready.pop_first() {
        if let Some(deps) = dependents.get(&curr) {
            decrement_dependents(deps, &mut in_degree, &mut ready);
        }
        topo.push(curr);
    }

    if topo.len() != expected_len {
        let cycle_nodes: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(slug, deg)| (deg > 0).then_some(slug))
            .collect();
        return Err(CortexError::DagCycle(cycle_nodes));
    }
    Ok(topo)
}

fn decrement_dependents(
    deps: &[String],
    in_degree: &mut BTreeMap<String, usize>,
    ready: &mut BTreeSet<String>,
) {
    for dep in deps {
        if let Some(deg) = in_degree.get_mut(dep) {
            *deg = deg.saturating_sub(1);
            if *deg == 0 {
                ready.insert(dep.clone());
            }
        }
    }
}

fn populate_transitive_prereq_masks(nodes: &mut BTreeMap<String, PrimitiveNode>, topo: &[String]) {
    for slug in topo {
        let prereq_list = nodes
            .get(slug)
            .map(|n| n.prereqs.clone())
            .unwrap_or_default();
        let mut direct = PrimitiveSet::EMPTY;
        let mut transitive = PrimitiveSet::EMPTY;
        for p_slug in &prereq_list {
            if let Some(p_node) = nodes.get(p_slug) {
                direct.insert(p_node.bit_index);
                transitive.insert(p_node.bit_index);
                transitive = transitive.union(p_node.transitive_prereq_mask);
            }
        }
        if let Some(node) = nodes.get_mut(slug) {
            node.direct_prereq_mask = direct;
            node.transitive_prereq_mask = transitive;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_embedded_26_family_primitives_dag_without_cycles_or_orphans() {
        let dag = PrimitivesDag::load_embedded().unwrap();
        assert!(dag.len() >= 210, "expected ~216 nodes, got {}", dag.len());
        assert_eq!(dag.topological_order().len(), dag.len());
        assert_eq!(dag.all_mask().count_ones() as usize, dag.len());

        let mut seen_families = BTreeSet::new();
        for node in dag.nodes().values() {
            assert!(node.code.is_valid_family());
            seen_families.insert(node.code.family());
        }
        assert_eq!(
            seen_families.len(),
            26,
            "all 26 families 0x01..=0x1A must exist"
        );

        // Transitive prerequisite check on biabductive-relational-contract-check
        let biab = dag
            .get_by_slug("biabductive-relational-contract-check")
            .unwrap();
        let parse_node = dag.get_by_slug("parse-dont-validate").unwrap();
        assert!(biab.transitive_prereq_mask.contains(parse_node.bit_index));
        assert!(
            dag.all_mask()
                .satisfies_prereqs(biab.transitive_prereq_mask)
        );
    }

    #[test]
    fn primitive_set_algebra_and_bisociative_sampling_enforce_distinct_families() {
        let dag = PrimitivesDag::load_embedded().unwrap();
        let mut set_a = PrimitiveSet::new();
        set_a.insert(0);
        set_a.insert(196);
        assert_eq!(set_a.count_ones(), 2);
        assert!(set_a.contains(0));
        assert!(set_a.contains(196));

        let mut set_b = PrimitiveSet::new();
        set_b.insert(196);
        set_b.insert(215);

        assert_eq!(set_a.intersect(set_b).iter_bits(), vec![196]);
        assert_eq!(set_a.union(set_b).iter_bits(), vec![0, 196, 215]);
        assert_eq!(
            PrimitiveSet::from_le_bytes(&set_a.union(set_b).to_le_bytes()),
            set_a.union(set_b)
        );

        let mut co = BTreeMap::new();
        co.insert((0, 196), 50);
        let combined = set_a.union(set_b);
        let (b1, b2) = combined.sample_bisociative_pair(&dag, &co, 42).unwrap();
        let f1 = dag.node_by_bit(b1).unwrap().code.family();
        let f2 = dag.node_by_bit(b2).unwrap().code.family();
        assert_ne!(f1, f2);
        // Should avoid high-co-occurrence (0, 196) in favor of (0, 215)
        assert_eq!((b1.min(b2), b1.max(b2)), (0, 215));
    }

    #[test]
    fn rejects_invalid_family_duplicate_bit_dangling_prereq_and_cycle() {
        let bad_fam = r#"{"schemaVersion":"1.4.0","primitives":{"bad":{"code":"0x1B00","bitIndex":0,"family":"x","modality":"hard_gate","prereqs":[],"invariant":"inv"}}}"#;
        assert!(PrimitivesDag::from_json_str(bad_fam).is_err());

        let dup_bit = r#"{"schemaVersion":"1.4.0","primitives":{
            "a":{"code":"0x0100","bitIndex":3,"family":"f","modality":"hard_gate","prereqs":[],"invariant":"i"},
            "b":{"code":"0x0101","bitIndex":3,"family":"f","modality":"hard_gate","prereqs":[],"invariant":"i"}
        }}"#;
        assert!(PrimitivesDag::from_json_str(dup_bit).is_err());

        let dangling = r#"{"schemaVersion":"1.4.0","primitives":{
            "a":{"code":"0x0100","bitIndex":0,"family":"f","modality":"hard_gate","prereqs":["ghost"],"invariant":"i"}
        }}"#;
        assert!(matches!(
            PrimitivesDag::from_json_str(dangling),
            Err(CortexError::DanglingPrerequisite { .. })
        ));

        let cycle = r#"{"schemaVersion":"1.4.0","primitives":{
            "a":{"code":"0x0100","bitIndex":0,"family":"f","modality":"hard_gate","prereqs":["c"],"invariant":"i"},
            "b":{"code":"0x0101","bitIndex":1,"family":"f","modality":"hard_gate","prereqs":["a"],"invariant":"i"},
            "c":{"code":"0x0102","bitIndex":2,"family":"f","modality":"hard_gate","prereqs":["b"],"invariant":"i"}
        }}"#;
        assert!(matches!(
            PrimitivesDag::from_json_str(cycle),
            Err(CortexError::DagCycle(nodes)) if nodes.len() == 3
        ));
    }
}
