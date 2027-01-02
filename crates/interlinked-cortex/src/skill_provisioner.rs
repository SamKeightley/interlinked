//! On-demand dynamic skill provisioner (`SkillProvisioner`) backed by the compiled-in
//! `interlinked-core` registry catalog and optional condensed repository skills.
//!
//! Ranks skills deterministically using hybrid lexical overlap + touched-path extension/directory
//! affinity + 512-bit SimHash Hamming similarity, packing strictly within a BPE token budget.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::markdown::parse_frontmatter;
use interlinked_core::registry::EMBEDDED_FILES;

use crate::repo_learner::{
    CondensedSkillArtifact, RepoKnowledgeGraph, RetrievalHit, hamming_similarity_512, simhash_512,
};
use crate::token_budget::estimate_bpe_tokens;

const DEFAULT_EXCERPT_TOKEN_CAP: usize = 240;
const MAX_PROVISIONED_FACTS: usize = 12;
const MAX_FACT_RESERVE_TOKENS: usize = 400;
const MAX_CONTENT_TF_CAP: u32 = 4;

const ID_EXACT_WEIGHT: u32 = 120;
const ID_PREFIX_WEIGHT: u32 = 45;
const DESC_EXACT_WEIGHT: u32 = 70;
const DESC_PREFIX_WEIGHT: u32 = 25;
const CONTENT_TF_WEIGHT: u32 = 25;
const DISTINCT_TERM_BONUS: u32 = 60;
const CONDENSED_MATCH_BONUS: u32 = 30;
const PATH_EXT_WEIGHT: u32 = 160;
const PATH_FILE_WEIGHT: u32 = 180;
const PATH_SEGMENT_WEIGHT: u32 = 140;
const SIMHASH_BASELINE: u32 = 240;

const GENERIC_PATH_SEGMENTS: &[&str] = &[
    "src", "lib", "mod", "index", "main", "crates", "packages", "apps", "tests", "test", "spec",
    "and", "the", "for", "with", "audit", "review", "skill", "skills", "rules", "core",
];

/// Indexed catalog metadata for a single embedded or condensed skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSkillEntry {
    pub id: String,
    pub scope: String,
    pub description: String,
    pub path_hints: Vec<String>,
    pub content: String,
    pub estimated_tokens: usize,
}

/// Ranked skill excerpt packed within the caller's BPE token budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedSkill {
    pub id: String,
    pub source: String,
    pub score: u32,
    pub description: String,
    pub excerpt: String,
    pub estimated_tokens: usize,
}

/// Budgeted bundle of dynamically provisioned skills and active repository facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedContext {
    pub query: String,
    pub skills: Vec<ProvisionedSkill>,
    pub facts: Vec<RetrievalHit>,
    pub total_tokens: usize,
    pub max_tokens: usize,
    pub dropped_for_budget: usize,
}

#[derive(Debug, Clone)]
struct PackMeta {
    name: String,
    description: String,
    globs: Vec<String>,
    detect_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct IndexedSkill {
    entry: CatalogSkillEntry,
    source: String,
    is_condensed: bool,
    id_terms: BTreeSet<String>,
    desc_terms: BTreeSet<String>,
    content_tf: BTreeMap<String, u32>,
    ext_hints: BTreeSet<String>,
    file_hints: BTreeSet<String>,
    segment_hints: BTreeSet<String>,
    signature: [u64; 8],
    excerpt: String,
    excerpt_tokens: usize,
}

#[derive(Debug, Default)]
struct TouchedPathSignals {
    extensions: BTreeSet<String>,
    filenames: BTreeSet<String>,
    segments: BTreeSet<String>,
}

/// Deterministic hybrid skill provisioner over embedded catalog skills and distilled repo skills.
#[derive(Debug, Clone, Default)]
pub struct SkillProvisioner {
    skills: Vec<IndexedSkill>,
}

impl SkillProvisioner {
    /// Loads all built-in skills (`core`, `stacks`, `domains`) directly from compiled-in
    /// `interlinked-core` registry assets with zero disk I/O.
    #[must_use]
    pub fn from_embedded_catalog() -> Self {
        let pack_meta = load_embedded_pack_meta();
        let mut skills = Vec::new();

        for &(rel_path, content) in EMBEDDED_FILES {
            if !is_embedded_skill_path(rel_path) {
                continue;
            }
            if let Some(indexed) = build_embedded_skill(rel_path, content, &pack_meta) {
                skills.push(indexed);
            }
        }

        skills.sort_by(|a, b| a.entry.id.cmp(&b.entry.id));
        Self { skills }
    }

    /// Constructs a provisioner from explicit [`CatalogSkillEntry`] records.
    #[must_use]
    pub fn from_entries(entries: Vec<CatalogSkillEntry>) -> Self {
        let mut skills: Vec<IndexedSkill> = entries
            .into_iter()
            .map(|entry| {
                let source = format!("catalog:{}", entry.scope);
                let is_condensed = entry.scope == "condensed";
                index_skill(entry, source, is_condensed, "")
            })
            .collect();
        skills.sort_by(|a, b| a.entry.id.cmp(&b.entry.id));
        Self { skills }
    }

    /// Appends condensed repository-specific skills distilled from [`RepoKnowledgeGraph`],
    /// replacing any prior entry with an identical skill `id`.
    #[must_use]
    pub fn with_condensed_skills(mut self, skills: Vec<CondensedSkillArtifact>) -> Self {
        for artifact in skills {
            let entry = catalog_entry_from_condensed(artifact);
            let indexed = index_skill(entry, "condensed".to_string(), true, "");
            if let Some(existing) = self
                .skills
                .iter_mut()
                .find(|s| s.entry.id == indexed.entry.id)
            {
                *existing = indexed;
            } else {
                self.skills.push(indexed);
            }
        }
        self.skills.sort_by(|a, b| a.entry.id.cmp(&b.entry.id));
        self
    }

    /// Returns the total number of indexed skills available for provisioning.
    #[must_use]
    pub fn skill_count(&self) -> usize {
        self.skills.len()
    }

    /// Ranks skills and optional repository knowledge facts for a task, packing at most
    /// `max_skills` skills strictly within `max_tokens` BPE tokens.
    #[must_use]
    pub fn provision_for_task(
        &self,
        query: &str,
        touched_paths: &[String],
        graph: Option<&RepoKnowledgeGraph>,
        max_tokens: usize,
        max_skills: usize,
    ) -> ProvisionedContext {
        if max_tokens == 0 {
            let dropped = if max_skills == 0 {
                0
            } else {
                self.skills.len().min(max_skills)
            };
            return ProvisionedContext {
                query: query.to_string(),
                skills: Vec::new(),
                facts: Vec::new(),
                total_tokens: 0,
                max_tokens: 0,
                dropped_for_budget: dropped,
            };
        }

        let (facts, fact_tokens) =
            query_graph_facts(query, touched_paths, graph, max_tokens, max_skills);
        let skill_budget = max_tokens.saturating_sub(fact_tokens);
        let (skills, skill_tokens, dropped_for_budget) =
            self.select_and_pack_skills(query, touched_paths, skill_budget, max_skills);

        ProvisionedContext {
            query: query.to_string(),
            skills,
            facts,
            total_tokens: skill_tokens.saturating_add(fact_tokens),
            max_tokens,
            dropped_for_budget,
        }
    }

    fn select_and_pack_skills(
        &self,
        query: &str,
        touched_paths: &[String],
        skill_budget: usize,
        max_skills: usize,
    ) -> (Vec<ProvisionedSkill>, usize, usize) {
        if max_skills == 0 {
            return (Vec::new(), 0, 0);
        }

        let trimmed_query = query.trim();
        let query_terms: BTreeSet<String> = tokenize_terms(trimmed_query).into_iter().collect();
        let path_signals = extract_touched_path_signals(touched_paths);
        let has_signal = !query_terms.is_empty() || !touched_paths.is_empty();
        let combined_signal = build_simhash_query(trimmed_query, touched_paths);
        let query_sig = simhash_512(&combined_signal);

        let mut ranked: Vec<(u32, usize)> = self
            .skills
            .iter()
            .enumerate()
            .map(|(idx, skill)| {
                let score = score_skill(skill, &query_terms, &path_signals, &query_sig, has_signal);
                (score, idx)
            })
            .filter(|(score, _)| !has_signal || *score > 0)
            .collect();

        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| self.skills[a.1].entry.id.cmp(&self.skills[b.1].entry.id))
        });

        let mut packed = Vec::new();
        let mut used_tokens = 0usize;
        let mut dropped_for_budget = 0usize;

        for (score, idx) in ranked {
            if packed.len() >= max_skills {
                break;
            }
            let skill = &self.skills[idx];
            let next_tokens = used_tokens.saturating_add(skill.excerpt_tokens);
            if next_tokens <= skill_budget {
                used_tokens = next_tokens;
                packed.push(ProvisionedSkill {
                    id: skill.entry.id.clone(),
                    source: skill.source.clone(),
                    score,
                    description: skill.entry.description.clone(),
                    excerpt: skill.excerpt.clone(),
                    estimated_tokens: skill.excerpt_tokens,
                });
            } else {
                dropped_for_budget = dropped_for_budget.saturating_add(1);
            }
        }

        (packed, used_tokens, dropped_for_budget)
    }
}

fn query_graph_facts(
    query: &str,
    touched_paths: &[String],
    graph: Option<&RepoKnowledgeGraph>,
    max_tokens: usize,
    max_skills: usize,
) -> (Vec<RetrievalHit>, usize) {
    let Some(repo_graph) = graph else {
        return (Vec::new(), 0);
    };
    if repo_graph.active_count() == 0 {
        return (Vec::new(), 0);
    }

    let fact_budget = if max_skills == 0 {
        max_tokens
    } else {
        (max_tokens / 3).min(MAX_FACT_RESERVE_TOKENS)
    };
    if fact_budget == 0 {
        return (Vec::new(), 0);
    }

    let combined = build_simhash_query(query.trim(), touched_paths);
    let hits = repo_graph.query_hybrid(&combined, MAX_PROVISIONED_FACTS, fact_budget);
    let tokens: usize = hits.iter().map(|h| h.token_estimate).sum();
    (hits, tokens)
}

fn load_embedded_pack_meta() -> BTreeMap<String, PackMeta> {
    let mut map = BTreeMap::new();
    for &(rel_path, content) in EMBEDDED_FILES {
        let Some(scope_key) = pack_scope_from_manifest_path(rel_path) else {
            continue;
        };
        let Ok(json) = parse_json(content) else {
            continue;
        };
        let name = json
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        let description = json
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        let globs = extract_json_string_array(json.get("globs"));
        let detect_files = extract_json_string_array(json.get("detectFiles"));
        map.insert(
            scope_key,
            PackMeta {
                name,
                description,
                globs,
                detect_files,
            },
        );
    }
    map
}

fn pack_scope_from_manifest_path(rel_path: &str) -> Option<String> {
    if let Some(rest) = rel_path.strip_prefix("templates/stacks/") {
        let pack = rest.strip_suffix("/pack.json")?;
        if !pack.contains('/') && !pack.starts_with('_') {
            return Some(format!("stack:{pack}"));
        }
    }
    if let Some(rest) = rel_path.strip_prefix("templates/domains/") {
        let domain = rest.strip_suffix("/pack.json")?;
        if !domain.contains('/') && !domain.starts_with('_') {
            return Some(format!("domain:{domain}"));
        }
    }
    None
}

fn extract_json_string_array(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn is_embedded_skill_path(rel_path: &str) -> bool {
    rel_path.starts_with("templates/")
        && rel_path.ends_with("/SKILL.md")
        && !rel_path.contains("/_example/")
}

fn build_embedded_skill(
    rel_path: &str,
    content: &str,
    pack_meta: &BTreeMap<String, PackMeta>,
) -> Option<IndexedSkill> {
    let (scope, dir_slug) = parse_skill_scope_and_dir(rel_path)?;
    let fm = parse_frontmatter(content).unwrap_or_default();
    let id = fm
        .get("name")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(dir_slug);
    let description = fm
        .get("description")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_skill_description(content));

    let meta = pack_meta.get(&scope);
    let path_hints = build_path_hints(&scope, &id, meta);
    let extra_context = meta
        .map(|m| format!("{} {}", m.name, m.description))
        .unwrap_or_default();

    let entry = CatalogSkillEntry {
        id,
        scope,
        description,
        path_hints,
        content: content.to_string(),
        estimated_tokens: estimate_bpe_tokens(content),
    };

    Some(index_skill(
        entry,
        rel_path.to_string(),
        false,
        &extra_context,
    ))
}

fn parse_skill_scope_and_dir(rel_path: &str) -> Option<(String, String)> {
    let without_file = rel_path.strip_suffix("/SKILL.md")?;
    if let Some(rest) = without_file.strip_prefix("templates/core/.agents/skills/") {
        if !rest.is_empty() && !rest.contains('/') {
            return Some(("core".to_string(), rest.to_string()));
        }
        return None;
    }
    if let Some(rest) = without_file.strip_prefix("templates/stacks/") {
        let (pack, skill_dir) = rest.split_once("/skills/")?;
        if !pack.is_empty() && !skill_dir.is_empty() && !skill_dir.contains('/') {
            return Some((format!("stack:{pack}"), skill_dir.to_string()));
        }
        return None;
    }
    if let Some(rest) = without_file.strip_prefix("templates/domains/") {
        let (domain, skill_dir) = rest.split_once("/skills/")?;
        if !domain.is_empty() && !skill_dir.is_empty() && !skill_dir.contains('/') {
            return Some((format!("domain:{domain}"), skill_dir.to_string()));
        }
        return None;
    }
    None
}

fn build_path_hints(scope: &str, id: &str, meta: Option<&PackMeta>) -> Vec<String> {
    let mut hints = BTreeSet::new();
    if let Some(pack) = meta {
        for g in &pack.globs {
            hints.insert(g.clone());
        }
        for d in &pack.detect_files {
            hints.insert(d.clone());
        }
    }
    if let Some(slug) = scope.split_once(':').map(|(_, rhs)| rhs) {
        for tok in tokenize_terms(slug) {
            if tok.len() >= 2 && !is_generic_segment(&tok) {
                hints.insert(tok);
            }
        }
    }
    for tok in tokenize_terms(id) {
        if tok.len() >= 3 && !is_generic_segment(&tok) {
            hints.insert(tok);
        }
    }
    hints.into_iter().collect()
}

fn catalog_entry_from_condensed(artifact: CondensedSkillArtifact) -> CatalogSkillEntry {
    let mut hints = BTreeSet::new();
    for tok in tokenize_terms(&artifact.name) {
        if tok != "distilled" && tok.len() >= 2 && !is_generic_segment(&tok) {
            hints.insert(tok);
        }
    }
    for line in artifact.markdown.lines() {
        if let Some(start) = line.find('[')
            && let Some(end_rel) = line[start + 1..].find(']')
        {
            let bracketed = &line[start + 1..start + 1 + end_rel];
            if bracketed.contains('/') || bracketed.contains('.') {
                hints.insert(bracketed.to_string());
            }
        }
    }

    let estimated_tokens = if artifact.estimated_tokens > 0 {
        artifact.estimated_tokens
    } else {
        estimate_bpe_tokens(&artifact.markdown)
    };

    CatalogSkillEntry {
        id: artifact.name,
        scope: "condensed".to_string(),
        description: artifact.description,
        path_hints: hints.into_iter().collect(),
        content: artifact.markdown,
        estimated_tokens,
    }
}

fn index_skill(
    entry: CatalogSkillEntry,
    source: String,
    is_condensed: bool,
    extra_context: &str,
) -> IndexedSkill {
    let mut id_terms = BTreeSet::new();
    for tok in tokenize_terms(&entry.id) {
        id_terms.insert(tok);
    }
    for tok in tokenize_terms(&entry.scope) {
        if tok != "stack" && tok != "domain" && tok != "core" {
            id_terms.insert(tok);
        }
    }

    let mut desc_terms = BTreeSet::new();
    for tok in tokenize_terms(&entry.description) {
        desc_terms.insert(tok);
    }
    for tok in tokenize_terms(extra_context) {
        desc_terms.insert(tok);
    }

    let mut content_tf = BTreeMap::new();
    for tok in tokenize_terms(&entry.content) {
        let count = content_tf.entry(tok).or_insert(0u32);
        *count = count.saturating_add(1);
    }

    let (ext_hints, file_hints, segment_hints) = extract_skill_path_hints(&entry.path_hints);

    let sig_input = format!(
        "{} {} {} {} {}",
        entry.id, entry.scope, extra_context, entry.description, entry.content
    );
    let signature = simhash_512(&sig_input);
    let excerpt = build_skill_excerpt(&entry.content, DEFAULT_EXCERPT_TOKEN_CAP);
    let excerpt_tokens = estimate_bpe_tokens(&excerpt).max(1);

    IndexedSkill {
        entry,
        source,
        is_condensed,
        id_terms,
        desc_terms,
        content_tf,
        ext_hints,
        file_hints,
        segment_hints,
        signature,
        excerpt,
        excerpt_tokens,
    }
}

fn extract_skill_path_hints(
    raw_hints: &[String],
) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut exts = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut segs = BTreeSet::new();

    for raw in raw_hints {
        let norm = raw.trim().replace('\\', "/").to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        if let Some(ext) = extract_glob_extension(base) {
            exts.insert(ext);
        } else if base.contains('.') && !base.contains('*') {
            files.insert(base.to_string());
        } else if !base.contains('*') && base.len() >= 2 && !is_generic_segment(base) {
            segs.insert(base.to_string());
        }

        for part in norm.split('/') {
            let clean = part.trim_matches('*');
            if !clean.is_empty()
                && !clean.contains('.')
                && clean.len() >= 2
                && !is_generic_segment(clean)
            {
                segs.insert(clean.to_string());
            }
        }
    }

    (exts, files, segs)
}

fn extract_glob_extension(segment: &str) -> Option<String> {
    if let Some(after_star_dot) = segment.strip_prefix("*.")
        && !after_star_dot.is_empty()
        && !after_star_dot.contains('*')
    {
        return Some(format!(".{after_star_dot}"));
    }
    if let Some((_, ext)) = segment.rsplit_once('.')
        && !segment.starts_with('.')
        && !ext.is_empty()
        && !ext.contains('*')
        && ext.len() <= 6
    {
        return Some(format!(".{ext}"));
    }
    None
}

fn extract_touched_path_signals(touched_paths: &[String]) -> TouchedPathSignals {
    let mut signals = TouchedPathSignals::default();
    for raw in touched_paths {
        let norm = raw
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        if !base.is_empty() {
            signals.filenames.insert(base.to_string());
            if let Some((_, ext)) = base.rsplit_once('.')
                && !ext.is_empty()
                && ext.len() <= 6
            {
                signals.extensions.insert(format!(".{ext}"));
            }
        }
        for seg in norm.split('/') {
            let stem = seg.rsplit_once('.').map_or(seg, |(s, _)| s);
            for tok in tokenize_terms(stem) {
                if tok.len() >= 2 && !is_generic_segment(&tok) {
                    signals.segments.insert(tok);
                }
            }
        }
    }
    signals
}

fn score_skill(
    skill: &IndexedSkill,
    query_terms: &BTreeSet<String>,
    path_signals: &TouchedPathSignals,
    query_sig: &[u64; 8],
    has_signal: bool,
) -> u32 {
    if !has_signal {
        return 1;
    }

    let lexical = score_lexical_overlap(skill, query_terms);
    let path_affinity = score_path_affinity(skill, path_signals);
    let sim_raw = hamming_similarity_512(query_sig, &skill.signature);
    let sim_bonus = sim_raw.saturating_sub(SIMHASH_BASELINE);

    let condensed_bonus = if skill.is_condensed && (lexical > 0 || path_affinity > 0) {
        CONDENSED_MATCH_BONUS
    } else {
        0
    };

    lexical
        .saturating_add(path_affinity)
        .saturating_add(sim_bonus)
        .saturating_add(condensed_bonus)
}

fn score_lexical_overlap(skill: &IndexedSkill, query_terms: &BTreeSet<String>) -> u32 {
    if query_terms.is_empty() {
        return 0;
    }

    let mut score = 0u32;
    let mut distinct = 0u32;

    for qt in query_terms {
        let mut matched = false;
        if skill.id_terms.contains(qt) {
            score = score.saturating_add(ID_EXACT_WEIGHT);
            matched = true;
        } else if qt.len() >= 4 && skill.id_terms.iter().any(|t| t.starts_with(qt)) {
            score = score.saturating_add(ID_PREFIX_WEIGHT);
            matched = true;
        }

        if skill.desc_terms.contains(qt) {
            score = score.saturating_add(DESC_EXACT_WEIGHT);
            matched = true;
        } else if qt.len() >= 4 && skill.desc_terms.iter().any(|t| t.starts_with(qt)) {
            score = score.saturating_add(DESC_PREFIX_WEIGHT);
            matched = true;
        }

        let tf = skill
            .content_tf
            .get(qt)
            .copied()
            .unwrap_or(0)
            .min(MAX_CONTENT_TF_CAP);
        if tf > 0 {
            score = score.saturating_add(tf.saturating_mul(CONTENT_TF_WEIGHT));
            matched = true;
        }

        if matched {
            distinct = distinct.saturating_add(1);
        }
    }

    score.saturating_add(distinct.saturating_mul(DISTINCT_TERM_BONUS))
}

fn score_path_affinity(skill: &IndexedSkill, signals: &TouchedPathSignals) -> u32 {
    let mut score = 0u32;

    let ext_hits = signals
        .extensions
        .iter()
        .filter(|ext| skill.ext_hints.contains(*ext))
        .count()
        .min(2);
    score = score.saturating_add(
        u32::try_from(ext_hits)
            .unwrap_or(2)
            .saturating_mul(PATH_EXT_WEIGHT),
    );

    let file_hits = signals
        .filenames
        .iter()
        .filter(|f| skill.file_hints.contains(*f))
        .count()
        .min(2);
    score = score.saturating_add(
        u32::try_from(file_hits)
            .unwrap_or(2)
            .saturating_mul(PATH_FILE_WEIGHT),
    );

    let seg_hits = signals
        .segments
        .iter()
        .filter(|seg| skill.segment_hints.contains(*seg) || skill.id_terms.contains(*seg))
        .count()
        .min(3);
    score = score.saturating_add(
        u32::try_from(seg_hits)
            .unwrap_or(3)
            .saturating_mul(PATH_SEGMENT_WEIGHT),
    );

    score
}

fn build_simhash_query(query: &str, touched_paths: &[String]) -> String {
    if touched_paths.is_empty() {
        return query.to_string();
    }
    let joined_paths = touched_paths.join(" ");
    if query.is_empty() {
        joined_paths
    } else {
        format!("{query} {joined_paths}")
    }
}

fn build_skill_excerpt(content: &str, max_tokens: usize) -> String {
    let body = strip_frontmatter_body(content).trim();
    if body.is_empty() {
        return content.trim().to_string();
    }
    if estimate_bpe_tokens(body) <= max_tokens {
        return body.to_string();
    }

    let mut out = String::new();
    for line in body.lines() {
        let trial = if out.is_empty() {
            line.to_string()
        } else {
            format!("{out}\n{line}")
        };
        if estimate_bpe_tokens(&trial) + 2 <= max_tokens {
            out = trial;
        } else {
            break;
        }
    }

    if out.is_empty() {
        let mut clipped = String::new();
        for ch in body.chars() {
            clipped.push(ch);
            if estimate_bpe_tokens(&clipped) + 2 >= max_tokens {
                break;
            }
        }
        format!("{}...", clipped.trim_end())
    } else {
        format!("{out}\n...")
    }
}

fn strip_frontmatter_body(md: &str) -> &str {
    let stripped = md.strip_prefix('\u{feff}').unwrap_or(md);
    if let Some(after_open) = stripped
        .strip_prefix("---\n")
        .or_else(|| stripped.strip_prefix("---\r\n"))
        && let Some(close_pos) = after_open.find("\n---")
    {
        let tail = &after_open[close_pos + 4..];
        return tail.trim_start_matches(['\r', '\n']);
    }
    stripped
}

fn fallback_skill_description(content: &str) -> String {
    strip_frontmatter_body(content)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.trim_start_matches('#').trim().to_string())
        .unwrap_or_else(|| "Embedded engineering skill".to_string())
}

fn is_generic_segment(seg: &str) -> bool {
    GENERIC_PATH_SEGMENTS.contains(&seg)
}

fn tokenize_terms(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut prev_was_lower = false;

    for ch in text.chars() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                terms.push(std::mem::take(&mut current));
            }
            prev_was_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_was_lower && !current.is_empty() {
            terms.push(std::mem::take(&mut current));
        }
        for low in ch.to_lowercase() {
            current.push(low);
        }
        prev_was_lower = ch.is_lowercase();
    }
    if !current.is_empty() {
        terms.push(current);
    }
    terms
}

#[cfg(test)]
#[path = "skill_provisioner_tests.rs"]
mod tests;
