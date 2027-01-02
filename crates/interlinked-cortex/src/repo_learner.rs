//! Repository Knowledge Graph (`RepoKnowledgeGraph`), deterministic 512-bit binary-quantized
//! SimHash (`simhash_512`), bi-temporal drift quarantine, hybrid token-budgeted retrieval,
//! and repeated-pattern skill distillation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use interlinked_core::json::JsonValue;
use interlinked_crypto::sha256_bytes;

use crate::CortexError;
use crate::token_budget::estimate_bpe_tokens;

const SCHEMA_VERSION: i64 = 1;
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const SHINGLE_DOMAIN_TAG: u64 = 0x5348_494e_474c_4533;
const BIGRAM_DOMAIN_TAG: u64 = 0x4249_4752_414d_3232;

const PATH_EXACT_WEIGHT: u64 = 120;
const SUMMARY_EXACT_WEIGHT: u64 = 80;
const PREFIX_MATCH_WEIGHT: u64 = 30;
const DISTINCT_TERM_BONUS: u64 = 60;
const MAX_TERM_TF_CAP: u64 = 4;

/// Semantic category of a distilled repository fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DistilledFactKind {
    SymbolContract,
    ArchitectureDecision,
    ConversationLesson,
    BugRootCause,
    HotFilePattern,
}

impl DistilledFactKind {
    /// Returns the canonical lowercase snake_case identifier for this fact kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SymbolContract => "symbol_contract",
            Self::ArchitectureDecision => "architecture_decision",
            Self::ConversationLesson => "conversation_lesson",
            Self::BugRootCause => "bug_root_cause",
            Self::HotFilePattern => "hot_file_pattern",
        }
    }

    /// Parses a fact kind from snake_case, kebab-case, or PascalCase text.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "symbol_contract" | "symbolcontract" => Some(Self::SymbolContract),
            "architecture_decision" | "architecturedecision" => Some(Self::ArchitectureDecision),
            "conversation_lesson" | "conversationlesson" => Some(Self::ConversationLesson),
            "bug_root_cause" | "bugrootcause" => Some(Self::BugRootCause),
            "hot_file_pattern" | "hotfilepattern" => Some(Self::HotFilePattern),
            _ => None,
        }
    }

    #[must_use]
    const fn is_skill_distillable(self) -> bool {
        matches!(
            self,
            Self::ConversationLesson | Self::BugRootCause | Self::HotFilePattern
        )
    }
}

impl fmt::Display for DistilledFactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bi-temporal distilled repository fact anchored to a file Merkle digest and 512-bit SimHash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistilledFact {
    pub fact_id: String,
    pub kind: DistilledFactKind,
    pub subject_path: String,
    pub merkle_hash: [u8; 32],
    pub created_epoch: u64,
    pub valid_until_epoch: Option<u64>,
    pub summary: String,
    pub token_estimate: usize,
    pub occurrences: u32,
    pub signature_bits: [u64; 8],
}

/// Ranked active fact returned by [`RepoKnowledgeGraph::query_hybrid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetrievalHit {
    pub fact_id: String,
    pub kind: DistilledFactKind,
    pub subject_path: String,
    pub summary: String,
    pub score: u64,
    pub token_estimate: usize,
}

/// Repeated active fact ready to graduate into a condensed skill or 0-token gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDistillationCandidate {
    pub subject_path: String,
    pub kind: DistilledFactKind,
    pub occurrences: u32,
    pub distilled_rule: String,
    pub estimated_tokens: usize,
}

/// Computes a deterministic 512-bit binary-quantized SimHash over token unigrams,
/// adjacent token bigrams, and 3-byte subword shingles using FNV-1a + SplitMix64.
#[must_use]
pub fn simhash_512(text: &str) -> [u64; 8] {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return [0u64; 8];
    }

    let mut acc = [0i32; 512];
    let terms = tokenize_terms(trimmed);
    if terms.is_empty() {
        accumulate_weighted_hash(&mut acc, fnv1a_64(trimmed.as_bytes()), 1);
    } else {
        for term in &terms {
            accumulate_weighted_hash(&mut acc, fnv1a_64(term.as_bytes()), 3);
            accumulate_char_shingles(&mut acc, term, 1);
        }
        for pair in terms.windows(2) {
            let bigram_seed = fnv1a_64_pair(pair[0].as_bytes(), pair[1].as_bytes());
            accumulate_weighted_hash(&mut acc, bigram_seed, 2);
        }
    }

    quantize_accumulator(&acc)
}

/// Returns `512 - hamming_distance(a, b)` in `0..=512` using hardware popcount (`u64::count_ones`).
#[must_use]
pub fn hamming_similarity_512(a: &[u64; 8], b: &[u64; 8]) -> u32 {
    let mut distance = 0u32;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        distance = distance.saturating_add((lhs ^ rhs).count_ones());
    }
    512u32.saturating_sub(distance)
}

/// Bi-temporal repository knowledge graph supporting drift quarantine, hybrid budgeted retrieval,
/// and repeated-pattern skill distillation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoKnowledgeGraph {
    facts: Vec<DistilledFact>,
}

impl RepoKnowledgeGraph {
    /// Creates an empty [`RepoKnowledgeGraph`].
    #[must_use]
    pub const fn new() -> Self {
        Self { facts: Vec::new() }
    }

    /// Total number of stored facts (both active and quarantined).
    #[must_use]
    pub fn len(&self) -> usize {
        self.facts.len()
    }

    /// Returns `true` when no facts are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }

    /// Number of currently active facts (`valid_until_epoch.is_none()`).
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.facts
            .iter()
            .filter(|f| f.valid_until_epoch.is_none())
            .count()
    }

    /// Number of bi-temporally quarantined facts (`valid_until_epoch.is_some()`).
    #[must_use]
    pub fn quarantined_count(&self) -> usize {
        self.facts
            .iter()
            .filter(|f| f.valid_until_epoch.is_some())
            .count()
    }

    /// Returns all stored facts in insertion order.
    #[must_use]
    pub fn facts(&self) -> &[DistilledFact] {
        &self.facts
    }

    /// Ingests a distilled fact, deduplicating active facts by `(kind, subject_path, summary)`
    /// by incrementing `occurrences`, and computing `estimate_bpe_tokens` and `simhash_512`.
    pub fn ingest_fact(
        &mut self,
        kind: DistilledFactKind,
        subject_path: &str,
        merkle_hash: [u8; 32],
        epoch: u64,
        summary: &str,
    ) -> String {
        let norm_path = normalize_subject_path(subject_path);
        let norm_summary = summary.trim().to_string();

        if let Some(existing) = self.facts.iter_mut().find(|fact| {
            fact.valid_until_epoch.is_none()
                && fact.kind == kind
                && fact.subject_path == norm_path
                && fact.summary == norm_summary
        }) {
            existing.occurrences = existing.occurrences.saturating_add(1);
            return existing.fact_id.clone();
        }

        let fact_id = self.allocate_fact_id(kind, &norm_path, &merkle_hash, epoch, &norm_summary);
        let combined = format!("{norm_path}: {norm_summary}");
        let token_estimate = estimate_bpe_tokens(&combined);
        let signature_bits = simhash_512(&combined);

        self.facts.push(DistilledFact {
            fact_id: fact_id.clone(),
            kind,
            subject_path: norm_path,
            merkle_hash,
            created_epoch: epoch,
            valid_until_epoch: None,
            summary: norm_summary,
            token_estimate,
            occurrences: 1,
            signature_bits,
        });

        fact_id
    }

    /// Quarantines every active fact for `subject_path` whose `merkle_hash` differs from
    /// `new_merkle_hash` by setting `valid_until_epoch = Some(now_epoch)`.
    /// Returns the number of newly quarantined facts.
    pub fn mark_path_drifted(
        &mut self,
        subject_path: &str,
        new_merkle_hash: [u8; 32],
        now_epoch: u64,
    ) -> usize {
        let norm_path = normalize_subject_path(subject_path);
        let mut quarantined = 0usize;

        for fact in &mut self.facts {
            if fact.valid_until_epoch.is_none()
                && fact.subject_path == norm_path
                && fact.merkle_hash != new_merkle_hash
            {
                fact.valid_until_epoch = Some(now_epoch);
                quarantined += 1;
            }
        }

        quarantined
    }

    /// Retrieves active facts matching `query` using combined lexical TF overlap
    /// (`subject_path` + `summary`) and 512-bit SimHash Hamming similarity, deterministically
    /// ordered by descending `score` then ascending `fact_id`, packed strictly within
    /// `max_token_budget` and `max_results`.
    #[must_use]
    pub fn query_hybrid(
        &self,
        query: &str,
        max_results: usize,
        max_token_budget: usize,
    ) -> Vec<RetrievalHit> {
        if max_results == 0 || max_token_budget == 0 {
            return Vec::new();
        }

        let trimmed_query = query.trim();
        let query_terms: BTreeSet<String> = tokenize_terms(trimmed_query).into_iter().collect();
        let query_sig = simhash_512(trimmed_query);
        let has_query = !trimmed_query.is_empty();

        let mut scored: Vec<RetrievalHit> = self
            .facts
            .iter()
            .filter(|fact| fact.valid_until_epoch.is_none())
            .map(|fact| score_fact(fact, &query_terms, &query_sig, has_query))
            .collect();

        scored.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.fact_id.cmp(&b.fact_id))
        });

        pack_within_budget(scored, max_results, max_token_budget)
    }

    /// Surfaces active repeated `ConversationLesson`, `BugRootCause`, and `HotFilePattern`
    /// facts with `occurrences >= min_occurrences` ready to graduate into condensed skills
    /// or 0-token gates.
    #[must_use]
    pub fn suggest_skill_distillations(
        &self,
        min_occurrences: u32,
    ) -> Vec<SkillDistillationCandidate> {
        let mut candidates: Vec<SkillDistillationCandidate> = self
            .facts
            .iter()
            .filter(|fact| {
                fact.valid_until_epoch.is_none()
                    && fact.kind.is_skill_distillable()
                    && fact.occurrences >= min_occurrences
            })
            .map(build_distillation_candidate)
            .collect();

        candidates.sort_by(|a, b| {
            b.occurrences
                .cmp(&a.occurrences)
                .then_with(|| a.subject_path.cmp(&b.subject_path))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.distilled_rule.cmp(&b.distilled_rule))
        });

        candidates
    }

    /// Serializes this knowledge graph into a deterministic [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("schema_version".to_string(), JsonValue::Int(SCHEMA_VERSION));
        let facts_json = self.facts.iter().map(fact_to_json).collect();
        root.insert("facts".to_string(), JsonValue::Array(facts_json));
        JsonValue::Object(root)
    }

    /// Deserializes and strictly validates a [`RepoKnowledgeGraph`] from a [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self, CortexError> {
        let obj = val.as_object().ok_or_else(|| {
            CortexError::InvalidSchema("RepoKnowledgeGraph root must be a JSON object".to_string())
        })?;

        let version = obj
            .get("schema_version")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| {
                CortexError::InvalidSchema("missing integer 'schema_version'".to_string())
            })?;
        if version != SCHEMA_VERSION {
            return Err(CortexError::InvalidSchema(format!(
                "unsupported RepoKnowledgeGraph schema_version {version}"
            )));
        }

        let raw_facts = obj
            .get("facts")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| CortexError::InvalidSchema("missing array 'facts'".to_string()))?;

        let mut facts = Vec::with_capacity(raw_facts.len());
        for (idx, item) in raw_facts.iter().enumerate() {
            facts.push(fact_from_json(item, idx)?);
        }

        Ok(Self { facts })
    }

    fn allocate_fact_id(
        &self,
        kind: DistilledFactKind,
        subject_path: &str,
        merkle_hash: &[u8; 32],
        epoch: u64,
        summary: &str,
    ) -> String {
        let mut payload = Vec::new();
        payload.extend_from_slice(kind.as_str().as_bytes());
        payload.push(0x1f);
        payload.extend_from_slice(subject_path.as_bytes());
        payload.push(0x1f);
        payload.extend_from_slice(merkle_hash);
        payload.extend_from_slice(&epoch.to_le_bytes());
        payload.push(0x1f);
        payload.extend_from_slice(summary.as_bytes());

        let digest = sha256_bytes(&payload);
        let base = format!("fact-{}", encode_hex(&digest[..8]));
        if !self.facts.iter().any(|f| f.fact_id == base) {
            return base;
        }

        let mut suffix = 1u32;
        loop {
            let candidate = format!("{base}-{suffix}");
            if !self.facts.iter().any(|f| f.fact_id == candidate) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }
}

fn normalize_subject_path(subject_path: &str) -> String {
    subject_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn fnv1a_64_pair(first: &[u8], second: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS ^ BIGRAM_DOMAIN_TAG;
    for &byte in first {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash ^= 0x1f;
    hash = hash.wrapping_mul(FNV_PRIME);
    for &byte in second {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn accumulate_weighted_hash(acc: &mut [i32; 512], seed: u64, weight: i32) {
    let mut state = seed;
    for lane in 0..8 {
        let bits = splitmix64_next(&mut state);
        let base = lane * 64;
        for bit in 0..64 {
            let delta = if ((bits >> bit) & 1) == 1 {
                weight
            } else {
                -weight
            };
            acc[base + bit] = acc[base + bit].saturating_add(delta);
        }
    }
}

fn accumulate_char_shingles(acc: &mut [i32; 512], term: &str, weight: i32) {
    let bytes = term.as_bytes();
    if bytes.len() < 4 {
        return;
    }
    for window in bytes.windows(3) {
        let seed = fnv1a_64(window) ^ SHINGLE_DOMAIN_TAG;
        accumulate_weighted_hash(acc, seed, weight);
    }
}

fn quantize_accumulator(acc: &[i32; 512]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (lane, word) in out.iter_mut().enumerate() {
        let base = lane * 64;
        let mut bits = 0u64;
        for bit in 0..64 {
            if acc[base + bit] > 0 {
                bits |= 1u64 << bit;
            }
        }
        *word = bits;
    }
    out
}

fn tokenize_terms(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut prev_was_lower = false;

    for ch in text.chars() {
        if !ch.is_alphanumeric() {
            flush_term(&mut terms, &mut current);
            prev_was_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_was_lower {
            flush_term(&mut terms, &mut current);
        }
        for low in ch.to_lowercase() {
            current.push(low);
        }
        prev_was_lower = ch.is_lowercase();
    }
    flush_term(&mut terms, &mut current);
    terms
}

fn flush_term(terms: &mut Vec<String>, current: &mut String) {
    if !current.is_empty() {
        terms.push(std::mem::take(current));
    }
}

fn score_fact(
    fact: &DistilledFact,
    query_terms: &BTreeSet<String>,
    query_sig: &[u64; 8],
    has_query: bool,
) -> RetrievalHit {
    let lexical = lexical_overlap_score(query_terms, &fact.subject_path, &fact.summary);
    let sim = if has_query {
        u64::from(hamming_similarity_512(query_sig, &fact.signature_bits))
    } else {
        0
    };

    RetrievalHit {
        fact_id: fact.fact_id.clone(),
        kind: fact.kind,
        subject_path: fact.subject_path.clone(),
        summary: fact.summary.clone(),
        score: lexical.saturating_add(sim),
        token_estimate: fact.token_estimate,
    }
}

fn lexical_overlap_score(query_terms: &BTreeSet<String>, path: &str, summary: &str) -> u64 {
    if query_terms.is_empty() {
        return 0;
    }

    let path_tf = term_frequency_map(path);
    let summary_tf = term_frequency_map(summary);
    let mut score = 0u64;
    let mut matched_distinct = 0u64;

    for qt in query_terms {
        let p_hits = path_tf.get(qt).copied().unwrap_or(0).min(MAX_TERM_TF_CAP);
        let s_hits = summary_tf
            .get(qt)
            .copied()
            .unwrap_or(0)
            .min(MAX_TERM_TF_CAP);
        if p_hits > 0 || s_hits > 0 {
            matched_distinct = matched_distinct.saturating_add(1);
            score = score
                .saturating_add(p_hits.saturating_mul(PATH_EXACT_WEIGHT))
                .saturating_add(s_hits.saturating_mul(SUMMARY_EXACT_WEIGHT));
        } else if qt.len() >= 4 && has_prefix_match(qt, &path_tf, &summary_tf) {
            matched_distinct = matched_distinct.saturating_add(1);
            score = score.saturating_add(PREFIX_MATCH_WEIGHT);
        }
    }

    score.saturating_add(matched_distinct.saturating_mul(DISTINCT_TERM_BONUS))
}

fn term_frequency_map(text: &str) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for term in tokenize_terms(text) {
        let count = map.entry(term).or_insert(0u64);
        *count = count.saturating_add(1);
    }
    map
}

fn has_prefix_match(
    query_term: &str,
    path_tf: &BTreeMap<String, u64>,
    summary_tf: &BTreeMap<String, u64>,
) -> bool {
    path_tf.keys().any(|k| k.starts_with(query_term))
        || summary_tf.keys().any(|k| k.starts_with(query_term))
}

fn pack_within_budget(
    sorted: Vec<RetrievalHit>,
    max_results: usize,
    max_token_budget: usize,
) -> Vec<RetrievalHit> {
    let mut packed = Vec::new();
    let mut used_tokens = 0usize;

    for hit in sorted {
        if packed.len() >= max_results {
            break;
        }
        let next_tokens = used_tokens.saturating_add(hit.token_estimate);
        if next_tokens <= max_token_budget {
            used_tokens = next_tokens;
            packed.push(hit);
        }
    }

    packed
}

fn build_distillation_candidate(fact: &DistilledFact) -> SkillDistillationCandidate {
    let distilled_rule = match fact.kind {
        DistilledFactKind::BugRootCause => {
            format!(
                "Gate [{}]: prevent recurrence — {}",
                fact.subject_path, fact.summary
            )
        }
        DistilledFactKind::HotFilePattern => {
            format!(
                "Skill [{}]: apply hot-file invariant — {}",
                fact.subject_path, fact.summary
            )
        }
        DistilledFactKind::ConversationLesson
        | DistilledFactKind::SymbolContract
        | DistilledFactKind::ArchitectureDecision => {
            format!("Rule [{}]: {}", fact.subject_path, fact.summary)
        }
    };
    let estimated_tokens = estimate_bpe_tokens(&distilled_rule);

    SkillDistillationCandidate {
        subject_path: fact.subject_path.clone(),
        kind: fact.kind,
        occurrences: fact.occurrences,
        distilled_rule,
        estimated_tokens,
    }
}

fn fact_to_json(fact: &DistilledFact) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("fact_id".to_string(), JsonValue::Str(fact.fact_id.clone()));
    obj.insert(
        "kind".to_string(),
        JsonValue::Str(fact.kind.as_str().to_string()),
    );
    obj.insert(
        "subject_path".to_string(),
        JsonValue::Str(fact.subject_path.clone()),
    );
    obj.insert(
        "merkle_hash".to_string(),
        JsonValue::Str(encode_hex(&fact.merkle_hash)),
    );
    obj.insert(
        "created_epoch".to_string(),
        encode_u64_json(fact.created_epoch),
    );
    obj.insert(
        "valid_until_epoch".to_string(),
        match fact.valid_until_epoch {
            Some(epoch) => encode_u64_json(epoch),
            None => JsonValue::Null,
        },
    );
    obj.insert("summary".to_string(), JsonValue::Str(fact.summary.clone()));
    obj.insert(
        "token_estimate".to_string(),
        encode_u64_json(fact.token_estimate as u64),
    );
    obj.insert(
        "occurrences".to_string(),
        JsonValue::Int(i64::from(fact.occurrences)),
    );
    let sig_array = fact
        .signature_bits
        .iter()
        .map(|&lane| JsonValue::Str(format!("{lane:016x}")))
        .collect();
    obj.insert("signature_bits".to_string(), JsonValue::Array(sig_array));
    JsonValue::Object(obj)
}

fn fact_from_json(val: &JsonValue, idx: usize) -> Result<DistilledFact, CortexError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CortexError::InvalidSchema(format!("facts[{idx}] must be a JSON object")))?;

    let fact_id = require_non_empty_str(obj, "fact_id", idx)?;
    let kind_raw = require_non_empty_str(obj, "kind", idx)?;
    let kind = DistilledFactKind::parse(&kind_raw).ok_or_else(|| {
        CortexError::InvalidSchema(format!("facts[{idx}].kind invalid value '{kind_raw}'"))
    })?;
    let subject_path = require_str(obj, "subject_path", idx)?;
    let merkle_hex = require_str(obj, "merkle_hash", idx)?;
    let merkle_hash = decode_hex_32(&merkle_hex, idx)?;
    let created_epoch = require_u64(obj, "created_epoch", idx)?;
    let valid_until_epoch = parse_optional_u64(obj, "valid_until_epoch", idx)?;
    let summary = require_str(obj, "summary", idx)?;
    let token_estimate_u64 = require_u64(obj, "token_estimate", idx)?;
    let token_estimate = usize::try_from(token_estimate_u64).map_err(|_| {
        CortexError::InvalidSchema(format!("facts[{idx}].token_estimate out of range"))
    })?;
    let occurrences_u64 = require_u64(obj, "occurrences", idx)?;
    let occurrences = u32::try_from(occurrences_u64)
        .ok()
        .filter(|&n| n >= 1)
        .ok_or_else(|| {
            CortexError::InvalidSchema(format!("facts[{idx}].occurrences must be >= 1"))
        })?;
    let signature_bits = parse_signature_bits(obj, idx)?;

    Ok(DistilledFact {
        fact_id,
        kind,
        subject_path,
        merkle_hash,
        created_epoch,
        valid_until_epoch,
        summary,
        token_estimate,
        occurrences,
        signature_bits,
    })
}

fn encode_u64_json(value: u64) -> JsonValue {
    match i64::try_from(value) {
        Ok(signed) => JsonValue::Int(signed),
        Err(_) => JsonValue::Str(value.to_string()),
    }
}

fn decode_u64_json(val: &JsonValue, field: &str, idx: usize) -> Result<u64, CortexError> {
    if let Some(n) = val.as_i64() {
        return u64::try_from(n).map_err(|_| {
            CortexError::InvalidSchema(format!("facts[{idx}].{field} must be non-negative"))
        });
    }
    if let Some(s) = val.as_str() {
        return s.parse::<u64>().map_err(|_| {
            CortexError::InvalidSchema(format!("facts[{idx}].{field} invalid u64 string"))
        });
    }
    Err(CortexError::InvalidSchema(format!(
        "facts[{idx}].{field} must be a non-negative integer"
    )))
}

fn require_str(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    idx: usize,
) -> Result<String, CortexError> {
    obj.get(field)
        .and_then(JsonValue::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| CortexError::InvalidSchema(format!("facts[{idx}] missing string '{field}'")))
}

fn require_non_empty_str(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    idx: usize,
) -> Result<String, CortexError> {
    let value = require_str(obj, field, idx)?;
    if value.trim().is_empty() {
        return Err(CortexError::InvalidSchema(format!(
            "facts[{idx}].{field} must not be empty"
        )));
    }
    Ok(value)
}

fn require_u64(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    idx: usize,
) -> Result<u64, CortexError> {
    let val = obj
        .get(field)
        .ok_or_else(|| CortexError::InvalidSchema(format!("facts[{idx}] missing '{field}'")))?;
    decode_u64_json(val, field, idx)
}

fn parse_optional_u64(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    idx: usize,
) -> Result<Option<u64>, CortexError> {
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(val) => decode_u64_json(val, field, idx).map(Some),
    }
}

fn parse_signature_bits(
    obj: &BTreeMap<String, JsonValue>,
    idx: usize,
) -> Result<[u64; 8], CortexError> {
    let arr = obj
        .get("signature_bits")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            CortexError::InvalidSchema(format!("facts[{idx}] missing array 'signature_bits'"))
        })?;
    if arr.len() != 8 {
        return Err(CortexError::InvalidSchema(format!(
            "facts[{idx}].signature_bits must have 8 lanes"
        )));
    }

    let mut out = [0u64; 8];
    for (lane_idx, (slot, val)) in out.iter_mut().zip(arr.iter()).enumerate() {
        let hex = val.as_str().ok_or_else(|| {
            CortexError::InvalidSchema(format!(
                "facts[{idx}].signature_bits[{lane_idx}] must be hex string"
            ))
        })?;
        if hex.len() != 16 {
            return Err(CortexError::InvalidSchema(format!(
                "facts[{idx}].signature_bits[{lane_idx}] must be 16 hex chars"
            )));
        }
        *slot = u64::from_str_radix(hex, 16).map_err(|_| {
            CortexError::InvalidSchema(format!(
                "facts[{idx}].signature_bits[{lane_idx}] invalid hex"
            ))
        })?;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str, idx: usize) -> Result<[u8; 32], CortexError> {
    if hex.len() != 64 {
        return Err(CortexError::InvalidSchema(format!(
            "facts[{idx}].merkle_hash must be 64 hex chars"
        )));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2], idx)?;
        let lo = hex_nibble(bytes[i * 2 + 1], idx)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8, idx: usize) -> Result<u8, CortexError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CortexError::InvalidSchema(format!(
            "facts[{idx}].merkle_hash contains invalid hex byte"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use interlinked_core::json::parse_json;

    use super::*;

    fn hash_byte(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn fact_kind_round_trips_str_and_parse() {
        let kinds = [
            DistilledFactKind::SymbolContract,
            DistilledFactKind::ArchitectureDecision,
            DistilledFactKind::ConversationLesson,
            DistilledFactKind::BugRootCause,
            DistilledFactKind::HotFilePattern,
        ];
        for kind in kinds {
            assert_eq!(DistilledFactKind::parse(kind.as_str()), Some(kind));
            assert_eq!(kind.to_string(), kind.as_str());
        }
        assert_eq!(
            DistilledFactKind::parse("Bug-Root-Cause"),
            Some(DistilledFactKind::BugRootCause)
        );
        assert_eq!(
            DistilledFactKind::parse("HotFilePattern"),
            Some(DistilledFactKind::HotFilePattern)
        );
        assert_eq!(DistilledFactKind::parse("unknown_kind"), None);
    }

    #[test]
    fn simhash_512_is_deterministic_and_separates_related_from_unrelated_text() {
        let a = simhash_512("Validate JWT signature expiry claims in auth middleware");
        let a_repeat = simhash_512("Validate JWT signature expiry claims in auth middleware");
        let near = simhash_512("Validate JWT signature expiry claims in auth verifier");
        let unrelated = simhash_512("WGSL shader uniform alignment buffer stride 16 bytes");

        assert_eq!(a, a_repeat);
        assert_eq!(hamming_similarity_512(&a, &a_repeat), 512);

        let sim_near = hamming_similarity_512(&a, &near);
        let sim_unrelated = hamming_similarity_512(&a, &unrelated);
        assert!(
            sim_near > sim_unrelated + 40,
            "expected near ({sim_near}) >> unrelated ({sim_unrelated})"
        );
        assert_eq!(simhash_512("   "), [0u64; 8]);
    }

    #[test]
    fn ingest_deduplicates_active_facts_and_increments_occurrences() {
        let mut graph = RepoKnowledgeGraph::new();
        assert!(graph.is_empty());

        let id1 = graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "./crates\\auth\\src\\jwt.rs",
            hash_byte(0x11),
            1_000,
            "  Reject expired JWT tokens before claim parsing  ",
        );
        let id2 = graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/auth/src/jwt.rs",
            hash_byte(0x11),
            1_050,
            "Reject expired JWT tokens before claim parsing",
        );
        let id3 = graph.ingest_fact(
            DistilledFactKind::ConversationLesson,
            "crates/auth/src/jwt.rs",
            hash_byte(0x11),
            1_060,
            "Reject expired JWT tokens before claim parsing",
        );

        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert_eq!(graph.len(), 2);
        assert_eq!(graph.active_count(), 2);
        assert_eq!(graph.quarantined_count(), 0);
        assert_eq!(graph.facts()[0].occurrences, 2);
        assert_eq!(graph.facts()[1].occurrences, 1);
        assert!(graph.facts()[0].token_estimate > 0);
    }

    #[test]
    fn bi_temporal_drift_quarantines_stale_facts_and_excludes_them_from_queries() {
        let mut graph = RepoKnowledgeGraph::new();
        let old_id = graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            "crates/auth/src/token.rs",
            hash_byte(0xaa),
            100,
            "verify_token returns static session lease without rotation",
        );
        let other_id = graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            "crates/auth/src/session.rs",
            hash_byte(0xbb),
            100,
            "session store persists token revocation epochs",
        );

        // Same merkle hash causes zero drift quarantines.
        assert_eq!(
            graph.mark_path_drifted("crates/auth/src/token.rs", hash_byte(0xaa), 200),
            0
        );
        assert_eq!(graph.active_count(), 2);

        // Changed merkle hash quarantines only the drifted path's stale facts.
        assert_eq!(
            graph.mark_path_drifted("crates/auth/src/token.rs", hash_byte(0xcc), 250),
            1
        );
        assert_eq!(graph.active_count(), 1);
        assert_eq!(graph.quarantined_count(), 1);
        assert_eq!(graph.facts()[0].valid_until_epoch, Some(250));

        // Re-ingesting updated contract creates a new active fact.
        let fresh_id = graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            "crates/auth/src/token.rs",
            hash_byte(0xcc),
            260,
            "verify_token enforces key rotation epoch checks",
        );
        assert_ne!(old_id, fresh_id);

        let hits = graph.query_hybrid("verify_token session lease rotation", 10, 500);
        assert!(hits.iter().all(|h| h.fact_id != old_id));
        assert!(hits.iter().any(|h| h.fact_id == fresh_id));
        assert!(hits.iter().any(|h| h.fact_id == other_id));
    }

    #[test]
    fn hybrid_query_ranks_deterministically_and_enforces_token_budget() {
        let mut graph = RepoKnowledgeGraph::new();
        let best_id = graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/interlinked-cortex/src/repo_learner.rs",
            hash_byte(1),
            10,
            "Use 512-bit SimHash Hamming similarity for hybrid retrieval",
        );
        let medium_id = graph.ingest_fact(
            DistilledFactKind::HotFilePattern,
            "crates/interlinked-cortex/src/token_budget.rs",
            hash_byte(2),
            11,
            "Conservative BPE token budget enforcement for retrieval cards",
        );
        let _noise_id = graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/mia-gpu/src/pipeline.rs",
            hash_byte(3),
            12,
            "Clamp viewport scissor rectangle to framebuffer dimensions",
        );

        let all_hits = graph.query_hybrid("SimHash hybrid retrieval repo learner", 10, 1_000);
        assert_eq!(all_hits.len(), 3);
        assert_eq!(all_hits[0].fact_id, best_id);
        assert_eq!(all_hits[1].fact_id, medium_id);
        assert!(all_hits[0].score > all_hits[1].score);
        assert!(all_hits[1].score > all_hits[2].score);

        // Tight budget packs strictly within max_token_budget.
        let tight_budget = all_hits[0].token_estimate + 1;
        let budgeted =
            graph.query_hybrid("SimHash hybrid retrieval repo learner", 10, tight_budget);
        let total_tokens: usize = budgeted.iter().map(|h| h.token_estimate).sum();
        assert!(total_tokens <= tight_budget);
        assert_eq!(budgeted.len(), 1);
        assert_eq!(budgeted[0].fact_id, best_id);

        assert!(graph.query_hybrid("SimHash", 0, 500).is_empty());
        assert!(graph.query_hybrid("SimHash", 5, 0).is_empty());
    }

    #[test]
    fn hybrid_query_breaks_ties_by_ascending_fact_id_and_skips_oversized_hits() {
        let mut graph = RepoKnowledgeGraph::new();
        let id_a = graph.ingest_fact(
            DistilledFactKind::ConversationLesson,
            "crates/a/mod.rs",
            hash_byte(10),
            1,
            "short note",
        );
        let id_b = graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/a/mod.rs",
            hash_byte(11),
            2,
            "short note",
        );

        // Empty query gives identical score=0 for both facts; tie-breaker must order ascending fact_id.
        let tied = graph.query_hybrid("", 10, 1_000);
        assert_eq!(tied.len(), 2);
        assert_eq!(tied[0].score, 0);
        assert_eq!(tied[1].score, 0);
        assert!(tied[0].fact_id < tied[1].fact_id);
        assert!(tied.iter().any(|h| h.fact_id == id_a));
        assert!(tied.iter().any(|h| h.fact_id == id_b));

        // Oversized top hit is skipped so a smaller active fact still fits within budget.
        let long_summary = "SimHash retrieval ".repeat(20);
        let _big = graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/big/mod.rs",
            hash_byte(12),
            3,
            &long_summary,
        );
        let small = graph.ingest_fact(
            DistilledFactKind::HotFilePattern,
            "crates/small/mod.rs",
            hash_byte(13),
            4,
            "SimHash retrieval",
        );
        let small_tokens = graph
            .facts()
            .iter()
            .find(|f| f.fact_id == small)
            .map_or(0, |f| f.token_estimate);
        let packed = graph.query_hybrid("SimHash retrieval", 5, small_tokens);
        assert_eq!(packed.len(), 1);
        assert_eq!(packed[0].fact_id, small);
    }

    #[test]
    fn suggest_skill_distillations_surfaces_only_active_repeated_graduatable_kinds() {
        let mut graph = RepoKnowledgeGraph::new();

        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/net/src/tls.rs",
                hash_byte(0x01),
                epoch,
                "Verify certificate SAN hostname before handshake completion",
            );
            graph.ingest_fact(
                DistilledFactKind::SymbolContract,
                "crates/net/src/tls.rs",
                hash_byte(0x01),
                epoch,
                "SymbolContract should never graduate as a skill candidate",
            );
        }

        for epoch in 10..=14 {
            graph.ingest_fact(
                DistilledFactKind::ConversationLesson,
                "crates/cli/src/main.rs",
                hash_byte(0x02),
                epoch,
                "Use PowerShell semicolons instead of POSIX && chaining",
            );
        }

        for epoch in 20..=23 {
            graph.ingest_fact(
                DistilledFactKind::HotFilePattern,
                "crates/core/src/json.rs",
                hash_byte(0x03),
                epoch,
                "Preserve unknown keys on schema forward-compatible merges",
            );
        }
        // Quarantine HotFilePattern fact so it should no longer be suggested.
        assert_eq!(
            graph.mark_path_drifted("crates/core/src/json.rs", hash_byte(0x04), 30),
            1
        );

        let suggestions = graph.suggest_skill_distillations(3);
        assert_eq!(suggestions.len(), 2);
        assert_eq!(suggestions[0].kind, DistilledFactKind::ConversationLesson);
        assert_eq!(suggestions[0].occurrences, 5);
        assert!(suggestions[0].estimated_tokens > 0);
        assert_eq!(suggestions[1].kind, DistilledFactKind::BugRootCause);
        assert_eq!(suggestions[1].occurrences, 3);
        assert!(suggestions[1].distilled_rule.contains("Gate ["));
    }

    #[test]
    fn json_round_trip_preserves_all_fields_and_rejects_corrupt_schema() -> Result<(), CortexError>
    {
        let mut graph = RepoKnowledgeGraph::new();
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/cortex/src/lib.rs",
            hash_byte(0xde),
            u64::MAX,
            "Maintain zero external dependencies across workspace",
        );
        graph.ingest_fact(
            DistilledFactKind::HotFilePattern,
            "crates/cortex/src/store.rs",
            hash_byte(0xad),
            500,
            "Keep 64-byte ILCX header deterministic little-endian",
        );
        graph.mark_path_drifted("crates/cortex/src/store.rs", hash_byte(0xef), 600);

        let serialized = graph.to_json().to_pretty_string();
        let parsed = parse_json(&serialized)?;
        let restored = RepoKnowledgeGraph::from_json(&parsed)?;
        assert_eq!(restored, graph);

        let bad_version = parse_json(r#"{"schema_version": 99, "facts": []}"#)?;
        assert!(RepoKnowledgeGraph::from_json(&bad_version).is_err());

        let bad_hex = parse_json(
            r#"{"schema_version": 1, "facts": [{
                "fact_id": "f1",
                "kind": "bug_root_cause",
                "subject_path": "a.rs",
                "merkle_hash": "zzzz",
                "created_epoch": 1,
                "valid_until_epoch": null,
                "summary": "bad",
                "token_estimate": 2,
                "occurrences": 1,
                "signature_bits": ["0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000"]
            }]}"#,
        )?;
        assert!(RepoKnowledgeGraph::from_json(&bad_hex).is_err());

        Ok(())
    }
}
