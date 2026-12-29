//! Ingestion Quotient Compiler & Retroactive Catalog Backfill Auditor (`SPECIFICATION.md` Section 2.1).
//!
//! Subtracts zero-lift pre-training boilerplate sentences, computes 4-word shingle Jaccard
//! cross-pack duplicate clusters across `templates/`, projects rules onto `PrimitiveSet`,
//! flags Stage-C deterministic gate graduation candidates, and emits an under-covered
//! Primitive Gap Ledger in `< 50 ms`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;
use interlinked_core::markdown::strip_code_fences;

use crate::CortexError;
use crate::primitives_dag::{PrimitiveCode, PrimitiveSet, PrimitivesDag};
use crate::token_budget::estimate_bpe_tokens;

const SHINGLE_WIDTH: usize = 4;
const MAX_SHINGLES_PER_CLAUSE: usize = 32;
const MAX_POSTING_LIST_LEN: usize = 16;
const DUPLICATE_JACCARD_MILLI_THRESHOLD: u32 = 350;

const BOILERPLATE_PHRASES: &[&str] = &[
    "write clean and maintainable code",
    "follow best practices",
    "follow standard conventions",
    "add comments to explain",
    "make sure your code works",
    "always test your code",
    "keep functions simple and readable",
    "handle errors properly",
    "in this tutorial we will",
    "welcome to this guide",
    "is a popular framework for",
    "don't forget to save",
    "ensure high code quality",
];

const DETERMINISTIC_BAN_VERBS: &[&str] = &[
    "forbid",
    "forbidden",
    "ban ",
    "banned",
    "never call",
    "never use",
    "never pass",
    "must not",
    "reject ",
    "disallow",
    "strictly ban",
];

const DETERMINISTIC_AST_MARKERS: &[&str] = &[
    "`", "::", "()", "#[", "select ", "unsafe", "unwrap", "expect(", "eval(", "0x", "<=", ">=",
];

const STALE_EPOCH_MARKERS: &[&str] = &[
    "deprecated",
    "replaced by",
    "manifest v3",
    "fips 203",
    "fips 204",
    "edition 2024",
    "fabric",
    "turbomodule",
    "pre-standard",
];

/// Classification slot assigned by the Quotient Compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClauseDisposition {
    PretrainingBoilerplate,
    LatentInvariant,
    StaleEpochJitDelta,
    StageCGateCandidate,
}

impl ClauseDisposition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PretrainingBoilerplate => "pretraining_boilerplate",
            Self::LatentInvariant => "latent_invariant",
            Self::StaleEpochJitDelta => "stale_epoch_jit_delta",
            Self::StageCGateCandidate => "stage_c_gate_candidate",
        }
    }
}

/// Single clause evaluated during skill quotienting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedClause {
    pub text: String,
    pub disposition: ClauseDisposition,
    pub matched_primitives: Vec<PrimitiveCode>,
    pub estimated_tokens: usize,
}

/// Result of dissolving an external `SKILL.md` into Interlinked's basis slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotientIngestPlan {
    pub original_tokens: usize,
    pub surviving_tokens: usize,
    pub subtracted_boilerplate_count: usize,
    pub projected_mask: PrimitiveSet,
    pub surviving_clauses: Vec<ProjectedClause>,
    pub stage_c_gate_candidates: Vec<String>,
    pub stale_epoch_deltas: Vec<String>,
}

impl QuotientIngestPlan {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "originalTokens".to_string(),
            JsonValue::Int(i64::try_from(self.original_tokens).unwrap_or(0)),
        );
        map.insert(
            "survivingTokens".to_string(),
            JsonValue::Int(i64::try_from(self.surviving_tokens).unwrap_or(0)),
        );
        map.insert(
            "subtractedBoilerplateCount".to_string(),
            JsonValue::Int(i64::try_from(self.subtracted_boilerplate_count).unwrap_or(0)),
        );
        map.insert(
            "projectedPrimitiveCount".to_string(),
            JsonValue::Int(i64::from(self.projected_mask.count_ones())),
        );
        map.insert(
            "stageCGateCandidates".to_string(),
            JsonValue::Array(
                self.stage_c_gate_candidates
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        map.insert(
            "staleEpochDeltas".to_string(),
            JsonValue::Array(
                self.stale_epoch_deltas
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        JsonValue::Object(map)
    }
}

/// Cross-pack duplicate prose cluster discovered via 4-word shingle Jaccard similarity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateCluster {
    pub jaccard_milli: u32,
    pub files: Vec<String>,
    pub sample_clause: String,
}

/// Deterministic prose rule ready to graduate to a 0-token Stage-C AST/fitness gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateGraduationCandidate {
    pub source_file: String,
    pub clause: String,
    pub suggested_primitive: Option<PrimitiveCode>,
    pub tokens_saved: usize,
}

/// Under-covered node in the 26-family Latent Primitives Gap Ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimitiveGapEntry {
    pub slug: String,
    pub code: PrimitiveCode,
    pub family: String,
    pub reference_count: usize,
    pub has_compiled_gate: bool,
}

/// Retroactive catalog backfill audit report across `templates/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotientAuditReport {
    pub scanned_files: usize,
    pub total_clauses: usize,
    pub boilerplate_clauses: usize,
    pub covered_primitives: PrimitiveSet,
    pub duplicate_clusters: Vec<DuplicateCluster>,
    pub gate_graduation_candidates: Vec<GateGraduationCandidate>,
    pub gap_ledger: Vec<PrimitiveGapEntry>,
}

impl QuotientAuditReport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "scannedFiles".to_string(),
            JsonValue::Int(i64::try_from(self.scanned_files).unwrap_or(0)),
        );
        map.insert(
            "totalClauses".to_string(),
            JsonValue::Int(i64::try_from(self.total_clauses).unwrap_or(0)),
        );
        map.insert(
            "boilerplateClauses".to_string(),
            JsonValue::Int(i64::try_from(self.boilerplate_clauses).unwrap_or(0)),
        );
        map.insert(
            "coveredPrimitives".to_string(),
            JsonValue::Int(i64::from(self.covered_primitives.count_ones())),
        );
        map.insert(
            "duplicateClusterCount".to_string(),
            JsonValue::Int(i64::try_from(self.duplicate_clusters.len()).unwrap_or(0)),
        );
        map.insert(
            "gateGraduationCandidateCount".to_string(),
            JsonValue::Int(i64::try_from(self.gate_graduation_candidates.len()).unwrap_or(0)),
        );
        map.insert(
            "gapLedgerCount".to_string(),
            JsonValue::Int(i64::try_from(self.gap_ledger.len()).unwrap_or(0)),
        );
        JsonValue::Object(map)
    }
}

struct PrimitiveKeywordIndex {
    term_to_bits: BTreeMap<String, Vec<(u8, u16)>>,
    bit_to_code: BTreeMap<u8, PrimitiveCode>,
}

impl PrimitiveKeywordIndex {
    fn build(dag: &PrimitivesDag) -> Self {
        let mut term_to_bits: BTreeMap<String, Vec<(u8, u16)>> = BTreeMap::new();
        let mut bit_to_code = BTreeMap::new();

        for node in dag.nodes().values() {
            bit_to_code.insert(node.bit_index, node.code);
            for part in node.slug.split('-') {
                if part.len() >= 3 && !is_stopword(part) {
                    term_to_bits
                        .entry(part.to_ascii_lowercase())
                        .or_default()
                        .push((node.bit_index, 3));
                }
            }
            for word in tokenize_normalized(&node.invariant) {
                if word.len() >= 5 && !is_stopword(&word) {
                    term_to_bits
                        .entry(word)
                        .or_default()
                        .push((node.bit_index, 1));
                }
            }
        }
        Self {
            term_to_bits,
            bit_to_code,
        }
    }

    fn project(&self, words: &[String]) -> Vec<(u8, PrimitiveCode)> {
        let mut scores: BTreeMap<u8, u16> = BTreeMap::new();
        let mut unique_words = BTreeSet::new();
        for w in words {
            if !unique_words.insert(w.as_str()) {
                continue;
            }
            if let Some(postings) = self.term_to_bits.get(w)
                && postings.len() <= 24
            {
                for &(bit, weight) in postings {
                    *scores.entry(bit).or_insert(0) += weight;
                }
            }
        }

        let mut ranked: Vec<(u16, u8)> = scores
            .into_iter()
            .filter_map(|(bit, sc)| (sc >= 3).then_some((sc, bit)))
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        ranked
            .into_iter()
            .take(3)
            .filter_map(|(_, bit)| self.bit_to_code.get(&bit).copied().map(|c| (bit, c)))
            .collect()
    }
}

/// Dissolves an external Markdown skill into surviving latent primitives, stale-epoch deltas,
/// and Stage-C zero-token deterministic gate candidates.
#[must_use]
pub fn ingest_external_skill(markdown: &str, dag: &PrimitivesDag) -> QuotientIngestPlan {
    let kw_index = PrimitiveKeywordIndex::build(dag);
    ingest_with_index(markdown, &kw_index)
}

fn ingest_with_index(markdown: &str, kw_index: &PrimitiveKeywordIndex) -> QuotientIngestPlan {
    let original_tokens = estimate_bpe_tokens(markdown);
    let clauses = extract_prose_clauses(markdown);

    let mut surviving_tokens = 0usize;
    let mut subtracted_boilerplate_count = 0usize;
    let mut projected_mask = PrimitiveSet::EMPTY;
    let mut surviving_clauses = Vec::new();
    let mut stage_c_gate_candidates = Vec::new();
    let mut stale_epoch_deltas = Vec::new();

    for clause in clauses {
        let words = tokenize_normalized(&clause);
        let lower = clause.to_ascii_lowercase();

        if !clause.contains('`') && is_pretraining_boilerplate(&lower, &words) {
            subtracted_boilerplate_count += 1;
            continue;
        }
        let hits = kw_index.project(&words);
        if hits.is_empty() && is_pretraining_boilerplate(&lower, &words) {
            subtracted_boilerplate_count += 1;
            continue;
        }

        let mut matched_primitives = Vec::with_capacity(hits.len());
        for (bit, code) in hits {
            projected_mask.insert(bit);
            matched_primitives.push(code);
        }

        let disposition = classify_clause(&clause, &lower);
        let estimated_tokens = estimate_bpe_tokens(&clause);
        match disposition {
            ClauseDisposition::PretrainingBoilerplate => {
                subtracted_boilerplate_count += 1;
                continue;
            }
            ClauseDisposition::StageCGateCandidate => {
                stage_c_gate_candidates.push(clause.clone());
            }
            ClauseDisposition::StaleEpochJitDelta => {
                surviving_tokens += estimated_tokens;
                stale_epoch_deltas.push(clause.clone());
            }
            ClauseDisposition::LatentInvariant => {
                surviving_tokens += estimated_tokens;
            }
        }

        surviving_clauses.push(ProjectedClause {
            text: clause,
            disposition,
            matched_primitives,
            estimated_tokens,
        });
    }

    QuotientIngestPlan {
        original_tokens,
        surviving_tokens,
        subtracted_boilerplate_count,
        projected_mask,
        surviving_clauses,
        stage_c_gate_candidates,
        stale_epoch_deltas,
    }
}

/// Scans `kit_root/templates` in `< 50 ms`, projecting existing skills and rules onto
/// `primitives.json`, clustering cross-pack 4-word shingle duplicates, flagging Stage-C gate
/// graduation candidates, and emitting an under-covered Primitive Gap Ledger.
pub fn audit_kit_catalog(kit_root: &Path) -> Result<QuotientAuditReport, CortexError> {
    let templates_dir = kit_root.join("templates");
    if !templates_dir.is_dir() {
        return Err(CortexError::InvalidSchema(format!(
            "templates directory not found under {}",
            kit_root.display()
        )));
    }

    let prim_path = templates_dir.join("primitives.json");
    let dag = if prim_path.is_file() {
        let raw = fs::read_to_string(&prim_path)?;
        PrimitivesDag::from_json_str(&raw)?
    } else {
        PrimitivesDag::load_embedded()?
    };

    let kw_index = PrimitiveKeywordIndex::build(&dag);
    let md_files = collect_template_markdown_files(kit_root, &templates_dir);

    let mut total_clauses = 0usize;
    let mut boilerplate_clauses = 0usize;
    let mut covered_primitives = PrimitiveSet::EMPTY;
    let mut ref_counts: BTreeMap<u8, usize> = BTreeMap::new();
    let mut gate_graduation_candidates = Vec::new();
    let mut shingle_records: Vec<ClauseShingleRecord> = Vec::new();

    for (rel_posix, abs_path) in &md_files {
        let Ok(content) = fs::read_to_string(abs_path) else {
            continue;
        };
        let pack_key = derive_pack_group_key(rel_posix);
        let plan = ingest_with_index(&content, &kw_index);
        boilerplate_clauses += plan.subtracted_boilerplate_count;
        total_clauses += plan.subtracted_boilerplate_count + plan.surviving_clauses.len();
        covered_primitives = covered_primitives.union(plan.projected_mask);

        for bit in plan.projected_mask.iter_bits() {
            *ref_counts.entry(bit).or_insert(0) += 1;
        }

        for sc in &plan.surviving_clauses {
            if sc.disposition == ClauseDisposition::StageCGateCandidate {
                gate_graduation_candidates.push(GateGraduationCandidate {
                    source_file: rel_posix.clone(),
                    clause: sc.text.clone(),
                    suggested_primitive: sc.matched_primitives.first().copied(),
                    tokens_saved: sc.estimated_tokens,
                });
            }
            let shingles = compute_4word_shingles(&sc.text);
            if shingles.len() >= 3 {
                shingle_records.push(ClauseShingleRecord {
                    rel_file: rel_posix.clone(),
                    pack_key: pack_key.clone(),
                    clause: sc.text.clone(),
                    shingles,
                });
            }
        }
    }

    let duplicate_clusters = cluster_cross_pack_duplicates(&shingle_records);
    let gap_ledger = build_gap_ledger(&dag, &ref_counts);

    Ok(QuotientAuditReport {
        scanned_files: md_files.len(),
        total_clauses,
        boilerplate_clauses,
        covered_primitives,
        duplicate_clusters,
        gate_graduation_candidates,
        gap_ledger,
    })
}

struct ClauseShingleRecord {
    rel_file: String,
    pack_key: String,
    clause: String,
    shingles: Vec<u64>,
}

fn cluster_cross_pack_duplicates(records: &[ClauseShingleRecord]) -> Vec<DuplicateCluster> {
    let shared_counts = count_shared_cross_pack_shingles(records);
    emit_duplicate_clusters(records, shared_counts)
}

fn count_shared_cross_pack_shingles(
    records: &[ClauseShingleRecord],
) -> BTreeMap<(usize, usize), usize> {
    let mut inverted: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, rec) in records.iter().enumerate() {
        for &sh in &rec.shingles {
            inverted.entry(sh).or_default().push(idx);
        }
    }

    let mut shared_counts: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for postings in inverted.values() {
        if postings.len() >= 2 && postings.len() <= MAX_POSTING_LIST_LEN {
            accumulate_posting_pairs(records, postings, &mut shared_counts);
        }
    }
    shared_counts
}

fn accumulate_posting_pairs(
    records: &[ClauseShingleRecord],
    postings: &[usize],
    shared_counts: &mut BTreeMap<(usize, usize), usize>,
) {
    for (pos, &i) in postings.iter().enumerate() {
        for &j in postings.get(pos + 1..).unwrap_or(&[]) {
            if records[i].pack_key != records[j].pack_key {
                *shared_counts.entry((i, j)).or_insert(0) += 1;
            }
        }
    }
}

fn emit_duplicate_clusters(
    records: &[ClauseShingleRecord],
    shared_counts: BTreeMap<(usize, usize), usize>,
) -> Vec<DuplicateCluster> {
    let mut clusters = Vec::new();
    let mut used_files: BTreeSet<(String, String)> = BTreeSet::new();
    for ((i, j), shared) in shared_counts {
        if shared < 2 {
            continue;
        }
        let milli = jaccard_sorted_u64_milli(&records[i].shingles, &records[j].shingles);
        if milli < DUPLICATE_JACCARD_MILLI_THRESHOLD {
            continue;
        }
        let (f_lo, f_hi) = if records[i].rel_file <= records[j].rel_file {
            (&records[i].rel_file, &records[j].rel_file)
        } else {
            (&records[j].rel_file, &records[i].rel_file)
        };
        let pair = (f_lo.clone(), f_hi.clone());
        if used_files.insert(pair.clone()) {
            clusters.push(DuplicateCluster {
                jaccard_milli: milli,
                files: vec![pair.0, pair.1],
                sample_clause: records[i].clause.clone(),
            });
        }
    }
    clusters.sort_by(|a, b| {
        b.jaccard_milli
            .cmp(&a.jaccard_milli)
            .then_with(|| a.files.cmp(&b.files))
    });
    clusters
}

fn jaccard_sorted_u64_milli(a: &[u64], b: &[u64]) -> u32 {
    let mut ia = 0usize;
    let mut ib = 0usize;
    let mut inter = 0usize;
    while ia < a.len() && ib < b.len() {
        match a[ia].cmp(&b[ib]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                ia += 1;
                ib += 1;
            }
            std::cmp::Ordering::Less => ia += 1,
            std::cmp::Ordering::Greater => ib += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    (inter * 1000)
        .checked_div(union)
        .map_or(0, |q| u32::try_from(q).unwrap_or(1000))
}

fn compute_4word_shingles(clause: &str) -> Vec<u64> {
    let words = tokenize_normalized(clause);
    if words.len() < SHINGLE_WIDTH {
        return Vec::new();
    }
    let mut hashes = Vec::with_capacity(words.len().min(MAX_SHINGLES_PER_CLAUSE));
    for win in words.windows(SHINGLE_WIDTH).take(MAX_SHINGLES_PER_CLAUSE) {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for w in win {
            for &b in w.as_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01B3);
            }
            h ^= 0xFF;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        hashes.push(h);
    }
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

fn build_gap_ledger(
    dag: &PrimitivesDag,
    ref_counts: &BTreeMap<u8, usize>,
) -> Vec<PrimitiveGapEntry> {
    let mut gaps = Vec::new();
    for node in dag.nodes().values() {
        let refs = ref_counts.get(&node.bit_index).copied().unwrap_or(0);
        let has_gate = !node.compiled_gate_ids.is_empty();
        if refs == 0 || (refs == 1 && !has_gate) {
            gaps.push(PrimitiveGapEntry {
                slug: node.slug.clone(),
                code: node.code,
                family: node.family.clone(),
                reference_count: refs,
                has_compiled_gate: has_gate,
            });
        }
    }
    gaps.sort_by(|a, b| {
        a.reference_count
            .cmp(&b.reference_count)
            .then_with(|| a.code.cmp(&b.code))
    });
    gaps
}

fn collect_template_markdown_files(
    kit_root: &Path,
    templates_dir: &Path,
) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![templates_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let is_shims = path.file_name().is_some_and(|n| n == "shims");
                if !is_shims {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|ext| ext == "md")
                && let Ok(rel) = path.strip_prefix(kit_root)
            {
                out.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn derive_pack_group_key(rel_posix: &str) -> String {
    let parts: Vec<&str> = rel_posix.split('/').collect();
    if parts.len() >= 3 && matches!(parts[1], "stacks" | "domains") {
        format!("{}/{}", parts[1], parts[2])
    } else {
        rel_posix.to_string()
    }
}

fn extract_prose_clauses(markdown: &str) -> Vec<String> {
    let body = strip_leading_frontmatter(markdown);
    let unfenced = strip_code_fences(body);
    let mut clauses = Vec::new();

    for raw_line in unfenced.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('|')
            || trimmed.starts_with("<!--")
        {
            continue;
        }
        let cleaned = strip_list_marker(trimmed);
        if cleaned.chars().count() >= 18 {
            clauses.push(cleaned.to_string());
        }
    }
    clauses
}

fn strip_leading_frontmatter(md: &str) -> &str {
    let trimmed = md.strip_prefix('\u{feff}').unwrap_or(md);
    if !trimmed.starts_with("---\n") && !trimmed.starts_with("---\r\n") {
        return trimmed;
    }
    if let Some(rest) = trimmed.get(4..)
        && let Some(end_rel) = rest.find("\n---")
    {
        let after = end_rel + 4;
        return rest.get(after..).unwrap_or("");
    }
    trimmed
}

fn strip_list_marker(line: &str) -> &str {
    if let Some(rest) = line
        .strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))
        .or_else(|| line.strip_prefix("> "))
    {
        return rest.trim();
    }
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0
        && let Some(rest) = line.get(digits..)
        && let Some(stripped) = rest.strip_prefix(". ")
    {
        return stripped.trim();
    }
    line
}

fn is_pretraining_boilerplate(lower: &str, words: &[String]) -> bool {
    if words.len() < 4 {
        return true;
    }
    BOILERPLATE_PHRASES
        .iter()
        .any(|phrase| lower.contains(phrase))
}

fn classify_clause(raw: &str, lower: &str) -> ClauseDisposition {
    let has_ban = DETERMINISTIC_BAN_VERBS.iter().any(|v| lower.contains(v));
    let has_ast = DETERMINISTIC_AST_MARKERS
        .iter()
        .any(|m| raw.contains(m) || lower.contains(m));
    if has_ban && has_ast {
        return ClauseDisposition::StageCGateCandidate;
    }
    if STALE_EPOCH_MARKERS.iter().any(|m| lower.contains(m)) {
        return ClauseDisposition::StaleEpochJitDelta;
    }
    ClauseDisposition::LatentInvariant
}

fn tokenize_normalized(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut curr = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            curr.push(ch.to_ascii_lowercase());
        } else if !curr.is_empty() {
            out.push(std::mem::take(&mut curr));
        }
    }
    if !curr.is_empty() {
        out.push(curr);
    }
    out
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "and"
            | "the"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "into"
            | "over"
            | "when"
            | "where"
            | "must"
            | "never"
            | "every"
            | "rather"
            | "than"
            | "using"
            | "without"
            | "across"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingest_external_skill_subtracts_boilerplate_projects_primitives_and_flags_gates() {
        let dag = PrimitivesDag::load_embedded().unwrap();
        let external_md = "\
---
name: community-crypto-tips
---
# Crypto & Async Tips

- Welcome to this guide where in this tutorial we will write clean and maintainable code.
- Always test your code and follow best practices for readable functions.
- Never call `RsaPrivateKey::new` or draft Kyber `0x6399`; combine ML-KEM-768 with X25519 via dual-PRF HKDF.
- Deprecated pre-standard draft Kyber codepoints were replaced by finalized FIPS 203 ML-KEM.
- Distributed monotonic join-semilattice state transitions achieve eventual consistency under CALM without global coordination locks.
";

        let plan = ingest_external_skill(external_md, &dag);
        assert!(plan.subtracted_boilerplate_count >= 2);
        assert!(plan.surviving_tokens < plan.original_tokens);
        assert!(!plan.projected_mask.is_empty());
        assert_eq!(plan.stage_c_gate_candidates.len(), 1);
        assert!(plan.stage_c_gate_candidates[0].contains("RsaPrivateKey::new"));
        assert_eq!(plan.stale_epoch_deltas.len(), 1);
        assert!(plan.to_json().get("projectedPrimitiveCount").is_some());
    }

    #[test]
    fn audit_kit_catalog_clusters_cross_pack_duplicates_and_emits_gap_ledger() {
        let tmp = std::env::temp_dir().join(format!(
            "interlinked-cortex-quotient-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("templates/stacks/pack-a/rules")).unwrap();
        fs::create_dir_all(tmp.join("templates/domains/pack-b/rules")).unwrap();

        let shared_line = "- Strictly forbid `Ordering::Relaxed` flag publication across threads without Acquire-Release memory synchronization barriers.";
        fs::write(
            tmp.join("templates/stacks/pack-a/rules/a.md"),
            format!("# A\n{shared_line}\n- Follow best practices everywhere.\n"),
        )
        .unwrap();
        fs::write(
            tmp.join("templates/domains/pack-b/rules/b.md"),
            format!("# B\n{shared_line}\n"),
        )
        .unwrap();

        let report = audit_kit_catalog(&tmp).unwrap();
        assert_eq!(report.scanned_files, 2);
        assert_eq!(report.duplicate_clusters.len(), 1);
        assert_eq!(report.duplicate_clusters[0].jaccard_milli, 1000);
        assert!(!report.gate_graduation_candidates.is_empty());
        assert!(!report.gap_ledger.is_empty());
        assert!(report.to_json().get("gapLedgerCount").is_some());

        let _ = fs::remove_dir_all(&tmp);

        // Also verify live repository catalog audit executes cleanly
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .to_path_buf();
        let live_report = audit_kit_catalog(&repo_root).unwrap();
        assert!(live_report.scanned_files >= 40);
        assert!(live_report.covered_primitives.count_ones() >= 50);
    }
}
